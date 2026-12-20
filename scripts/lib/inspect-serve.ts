/**
 * `kovo inspect serve`: a read-only localhost web UI + JSON API over one data dir, plus the canonical inspect route
 * table the `kovo inspect` CLI resolves every query subcommand through (one path for CLI and server).
 *
 * - Binds `127.0.0.1` only; any other host is refused before a socket opens, and a request whose `Host` header is not
 *   that loopback address is refused (DNS-rebinding guard). Only `GET` / `HEAD` are served: there is no mutation,
 *   login, or cookie route.
 * - `GET /` is a self-contained read-only inspect page (CSP: only its own hash-pinned inline script, same-origin
 *   `fetch`). It turns inspect dev mode on solely through the same-origin `/api/inspect/capabilities` probe — the
 *   route normal `kovo serve` does not have.
 * - Every query is the read-only `SessionQuery` core (`src/server/session-query/`); `/api/inspect/workspace` reads a
 *   `readOnly` Store via `initializeInspect` (no lock, migrations, recovery, or Execution).
 * - Every answer is `{ result, overlay }` (`inspect-overlay.ts`): `result` is the untouched query result, `overlay` the
 *   validated `--overlay` annotation (or `{ kind: 'none' }`).
 * - Scratch sidecars (explore rounds, browser visits) join from `--scratch <dir>`, else from `<data-dir>/scratch` when
 *   that directory exists, else the query is DB-only.
 */
import { createHash } from 'node:crypto'
import { statSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { join, resolve } from 'node:path'
import { initializeInspect } from '../../src/server.ts'
import { parseSessionId } from '../../src/server/core/ids/custody-ids.ts'
import {
  createSessionQuery,
  type ScratchScope,
  type SessionQuery,
} from '../../src/server/session-query/index.ts'
import {
  envelopeOf,
  InspectUsageError,
  type InspectEnvelope,
  type InspectOverlay,
} from './inspect-overlay.ts'

/** The only address `kovo inspect serve` binds. */
export const INSPECT_LOOPBACK_HOST = '127.0.0.1'
const INSPECT_API_PREFIX = '/api/inspect/'
/** Worker scratch dir auto-discovered under the data dir when `--scratch` is not given. */
const DATA_DIR_SCRATCH = 'scratch'

const isObject = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

function isDirectory(path: string): boolean {
  try {
    return statSync(path).isDirectory()
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return false
    throw error
  }
}

/**
 * The scratch scope every inspect query joins sidecars from: `--scratch <dir>` (must be a directory), else
 * `<dataDir>/scratch` when present, else DB-only.
 */
export function resolveInspectScratch(dataDir: string, explicit: string | undefined): ScratchScope {
  if (explicit !== undefined) {
    const dir = resolve(explicit)
    if (!isDirectory(dir)) throw new InspectUsageError(`--scratch ${dir}: not a directory`)
    return { kind: 'scratch', dir }
  }
  const discovered = join(dataDir, DATA_DIR_SCRATCH)
  return isDirectory(discovered) ? { kind: 'scratch', dir: discovered } : { kind: 'db_only' }
}

/** Canonical inspect path of a query (the CLI addresses queries by it). */
export const inspectPath = (...segments: readonly string[]): string =>
  INSPECT_API_PREFIX + segments.map(s => encodeURIComponent(s)).join('/')

/** A resolved inspect query: `missing` when the result is a not-found / absent lookup. */
type InspectAnswer =
  | { readonly kind: 'answer'; readonly missing: boolean; readonly body: InspectEnvelope }
  | { readonly kind: 'no_route' }
  | { readonly kind: 'bad_request'; readonly reason: string }

const MISSING_KINDS: ReadonlySet<unknown> = new Set(['not_found', 'session_absent', 'absent'])
function isMissing(result: unknown): boolean {
  if (!isObject(result)) return false
  if (MISSING_KINDS.has(result.kind)) return true
  // `ExchangeJoin.record` / `ToolCallJoin.turn` carry the lookup of a join.
  return [result.record, result.turn].some(v => isObject(v) && MISSING_KINDS.has(v.kind))
}

type QueryResult =
  | { readonly kind: 'result'; readonly result: unknown }
  | Exclude<InspectAnswer, { kind: 'answer' }>
const ok = (result: unknown): QueryResult => ({ kind: 'result', result })

function querySegments(
  sq: SessionQuery,
  segs: readonly string[],
  scratch: ScratchScope,
): QueryResult {
  const [root, id, leaf, ...rest] = segs
  if (root === 'runs' && id !== undefined) {
    if (leaf === 'summary' && rest.length === 0) return ok(sq.summary(id))
    if (leaf === 'timeline' && rest.length === 0) return ok(sq.timeline(id))
    if (leaf === 'why' && rest.length === 0) return ok(sq.why(id))
    if (leaf === 'exchanges' && rest.length === 1) return ok(sq.exchange(id, rest[0]!, scratch))
    if (leaf === 'diff' && rest.length === 2) return ok(sq.diff(id, rest[0]!, rest[1]!))
    return { kind: 'no_route' }
  }
  if (root === 'sessions' && id !== undefined) {
    const sessionId = parseSessionId(id)
    if (sessionId === null)
      return { kind: 'bad_request', reason: `invalid session id ${JSON.stringify(id)}` }
    if (leaf === undefined) return ok(sq.session(sessionId))
    if (leaf === 'tool-calls' && rest.length === 1 && rest[0] !== '')
      return ok(sq.toolCall(sessionId, scratch, rest[0]!))
    if (leaf === 'turns' && rest.length === 1) {
      const turn = Number(rest[0])
      if (!Number.isSafeInteger(turn) || turn < 1) {
        return {
          kind: 'bad_request',
          reason: `turn must be a positive integer, got ${JSON.stringify(rest[0])}`,
        }
      }
      return ok(sq.turn(sessionId, turn))
    }
  }
  return { kind: 'no_route' }
}

/** Resolve one canonical inspect path through `SessionQuery` and wrap it in the overlay envelope. */
export function answerInspectPath(
  sq: SessionQuery,
  path: string,
  scratch: ScratchScope,
  overlay: InspectOverlay,
): InspectAnswer {
  if (!path.startsWith(INSPECT_API_PREFIX)) return { kind: 'no_route' }
  let segs: string[]
  try {
    segs = path
      .slice(INSPECT_API_PREFIX.length)
      .split('/')
      .map(s => decodeURIComponent(s))
  } catch {
    return { kind: 'bad_request', reason: 'malformed percent-encoding in path' }
  }
  const resolved = querySegments(sq, segs, scratch)
  if (resolved.kind !== 'result') return resolved
  return {
    kind: 'answer',
    missing: isMissing(resolved.result),
    body: envelopeOf(resolved.result, overlay),
  }
}

/** Refuse every bind address except `127.0.0.1` (no `0.0.0.0`, `::`, LAN, or hostname binds). */
function assertInspectLoopbackHost(host: string): void {
  if (host !== INSPECT_LOOPBACK_HOST) {
    throw new InspectUsageError(
      `kovo inspect serve binds ${INSPECT_LOOPBACK_HOST} only; refusing --host ${host}`,
    )
  }
}

interface InspectServeOptions {
  readonly dataDir: string
  readonly host: string
  readonly port: number
  readonly overlay: InspectOverlay
  readonly scratch: ScratchScope
}

interface InspectServer {
  readonly url: string
  readonly close: () => Promise<void>
}

const ROUTES = [
  'GET /',
  'GET /api/inspect/capabilities',
  'GET /api/inspect/workspace',
  'GET /api/inspect/runs/:runId/summary',
  'GET /api/inspect/runs/:runId/timeline',
  'GET /api/inspect/runs/:runId/why',
  'GET /api/inspect/runs/:runId/exchanges/:exchangeId',
  'GET /api/inspect/runs/:runId/diff/:a/:b',
  'GET /api/inspect/sessions/:sessionId',
  'GET /api/inspect/sessions/:sessionId/turns/:turn',
  'GET /api/inspect/sessions/:sessionId/tool-calls/:toolCallId',
] as const

/**
 * The read-only inspect page's only script. Dev mode turns on only from the same-origin capabilities contract; every
 * value reaches the DOM through `textContent` (never HTML), and the page issues GETs only.
 */
const INSPECT_PAGE_SCRIPT = `
const el = id => document.getElementById(id)
async function show(path) {
  try {
    const res = await fetch(path, { headers: { accept: 'application/json' } })
    el('out').textContent = 'GET ' + path + ' -> ' + res.status + '\\n' + JSON.stringify(await res.json(), null, 2)
  } catch (error) {
    el('out').textContent = 'GET ' + path + ' failed: ' + String(error)
  }
}
async function probe() {
  let res
  try {
    res = await fetch('/api/inspect/capabilities', { headers: { accept: 'application/json' } })
  } catch (error) {
    return { on: false, detail: 'probe failed: ' + String(error) }
  }
  if (!res.ok) return { on: false, detail: '/api/inspect/capabilities returned ' + res.status }
  let caps
  try {
    caps = await res.json()
  } catch (error) {
    return { on: false, detail: 'capabilities are not JSON: ' + String(error) }
  }
  const on = caps !== null && caps.enabled === true && caps.mode === 'inspect-serve' && caps.readOnly === true
  return on ? { on, caps } : { on, detail: 'not a kovo inspect serve capabilities contract' }
}
const boot = (async () => {
  const mode = await probe()
  document.documentElement.dataset.inspectDevMode = mode.on ? 'on' : 'off'
  el('mode').textContent = mode.on ? 'Inspect · read-only · ' + mode.caps.host : 'Inspect dev mode is off: ' + mode.detail
  if (!mode.on) return
  for (const route of mode.caps.routes) {
    const item = document.createElement('li')
    item.textContent = route
    el('routes').append(item)
  }
  el('query').addEventListener('submit', event => {
    event.preventDefault()
    void show(el('path').value)
  })
  await show('/api/inspect/workspace')
})()
`
const INSPECT_PAGE_SCRIPT_HASH = createHash('sha256').update(INSPECT_PAGE_SCRIPT).digest('base64')
const INSPECT_PAGE_HTML = `<!doctype html>
<html lang="en" data-inspect-dev-mode="pending">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>kovo inspect (read-only)</title></head>
<body>
<header><strong>kovo inspect</strong> <span id="mode">probing /api/inspect/capabilities</span></header>
<form id="query"><input id="path" name="path" size="80" value="/api/inspect/workspace"> <button>GET</button></form>
<ul id="routes"></ul>
<pre id="out"></pre>
<script>${INSPECT_PAGE_SCRIPT}</script>
</body>
</html>
`
const INSPECT_PAGE_CSP = [
  "default-src 'none'",
  `script-src 'sha256-${INSPECT_PAGE_SCRIPT_HASH}'`,
  "connect-src 'self'",
  "base-uri 'none'",
  "form-action 'none'",
  "frame-ancestors 'none'",
].join('; ')

function send(
  res: ServerResponse,
  status: number,
  type: string,
  text: string,
  headers: Readonly<Record<string, string>> = {},
): void {
  res.writeHead(status, {
    'content-type': type,
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    'content-length': Buffer.byteLength(text),
    ...headers,
  })
  res.end(text)
}
const sendJson = (res: ServerResponse, status: number, body: unknown): void =>
  send(res, status, 'application/json; charset=utf-8', JSON.stringify(body))

/** The capabilities `overlay` member (`src/actions-inspect.ts` `InspectOverlayInfo`): file path + annotation keys. */
function overlayInfo(overlay: InspectOverlay) {
  return overlay.kind === 'annotation'
    ? { kind: 'overlay', path: overlay.path, keys: Object.keys(overlay.annotation) }
    : { kind: 'none' }
}

/** Start the read-only inspect server on `127.0.0.1:<port>` (`0` = ephemeral). */
export async function startInspectServer(options: InspectServeOptions): Promise<InspectServer> {
  assertInspectLoopbackHost(options.host)
  const runtime = initializeInspect(options.dataDir)
  const sq = createSessionQuery(options.dataDir)
  let allowedHosts: ReadonlySet<string> = new Set()
  const capabilities = {
    enabled: true,
    mode: 'inspect-serve',
    readOnly: true,
    host: INSPECT_LOOPBACK_HOST,
    overlay: overlayInfo(options.overlay),
    scratch: options.scratch,
    routes: ROUTES,
  }

  const handle = (req: IncomingMessage, res: ServerResponse): void => {
    if (!allowedHosts.has(req.headers.host ?? ''))
      return sendJson(res, 421, { error: 'misdirected_request' })
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      res.setHeader('allow', 'GET, HEAD')
      return sendJson(res, 405, { error: 'method_not_allowed', readOnly: true })
    }
    const { pathname } = new URL(req.url ?? '/', `http://${INSPECT_LOOPBACK_HOST}`)
    if (pathname === '/') {
      return send(res, 200, 'text/html; charset=utf-8', INSPECT_PAGE_HTML, {
        'content-security-policy': INSPECT_PAGE_CSP,
        'referrer-policy': 'no-referrer',
      })
    }
    if (pathname === `${INSPECT_API_PREFIX}capabilities`) return sendJson(res, 200, capabilities)
    if (pathname === `${INSPECT_API_PREFIX}workspace`)
      return sendJson(res, 200, envelopeOf(runtime.store.workspaceSummary(), options.overlay))
    const result = answerInspectPath(sq, pathname, options.scratch, options.overlay)
    switch (result.kind) {
      case 'answer':
        return sendJson(res, result.missing ? 404 : 200, result.body)
      case 'bad_request':
        return sendJson(res, 400, { error: 'bad_request', reason: result.reason })
      case 'no_route':
        return sendJson(res, 404, { error: 'no_route', routes: ROUTES })
    }
  }

  const server = createServer((req, res) => {
    try {
      handle(req, res)
    } catch (error) {
      sendJson(res, 500, {
        error: 'inspect_failed',
        message: error instanceof Error ? error.message : String(error),
      })
    }
  })
  try {
    await new Promise<void>((resolveListen, rejectListen) => {
      server.once('error', rejectListen)
      server.listen(options.port, INSPECT_LOOPBACK_HOST, () => {
        server.off('error', rejectListen)
        resolveListen()
      })
    })
  } catch (error) {
    await runtime.dispose()
    throw error
  }
  const { port } = server.address() as AddressInfo
  allowedHosts = new Set([`${INSPECT_LOOPBACK_HOST}:${port}`, `localhost:${port}`])
  return {
    url: `http://${INSPECT_LOOPBACK_HOST}:${port}`,
    close: async () => {
      await new Promise<void>(resolveClose => {
        server.close(() => resolveClose())
        server.closeAllConnections()
      })
      await runtime.dispose()
    },
  }
}
