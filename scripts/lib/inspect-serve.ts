/**
 * `kovo inspect serve`: a read-only localhost JSON server over one data dir, plus the canonical inspect route table the
 * `kovo inspect` CLI resolves every query subcommand through (one path for CLI and server).
 *
 * - Binds `127.0.0.1` only; any other host is refused before a socket opens, and a request whose `Host` header is not
 *   that loopback address is refused (DNS-rebinding guard).
 * - Every query is the read-only `SessionQuery` core (`src/server/session-query/`); `/api/inspect/workspace` reads a
 *   `readOnly` Store via `initializeInspect` (no lock, migrations, recovery, or Execution).
 * - `--overlay <path>`: a JSON object mapping canonical inspect paths to RFC 7386 JSON Merge Patches, applied to the
 *   response in memory only — never written to SQLite or any file.
 */
import { readFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { initializeInspect } from '../../src/server.ts'
import { parseSessionId } from '../../src/server/core/ids/custody-ids.ts'
import {
  createSessionQuery,
  type ScratchScope,
  type SessionQuery,
} from '../../src/server/session-query/index.ts'

/** The only address `kovo inspect serve` binds. */
export const INSPECT_LOOPBACK_HOST = '127.0.0.1'
const INSPECT_API_PREFIX = '/api/inspect/'

/** In-memory response overlay: canonical path -> JSON Merge Patch. */
export type InspectOverlay =
  | { readonly kind: 'none' }
  | {
      readonly kind: 'overlay'
      readonly path: string
      readonly patches: ReadonlyMap<string, unknown>
    }

export class InspectUsageError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'InspectUsageError'
  }
}

const isObject = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

/** RFC 7386 JSON Merge Patch: returns a new value; `target` is never mutated. */
function applyMergePatch(target: unknown, patch: unknown): unknown {
  if (!isObject(patch)) return patch
  const out: Record<string, unknown> = isObject(target) ? { ...target } : {}
  for (const [key, value] of Object.entries(patch)) {
    if (value === null) delete out[key]
    else out[key] = applyMergePatch(out[key], value)
  }
  return out
}

/** Read an overlay file once into memory. Fails closed on unreadable JSON or a key outside the inspect API. */
export function loadInspectOverlay(path: string): InspectOverlay {
  let parsed: unknown
  try {
    parsed = JSON.parse(readFileSync(path, 'utf8'))
  } catch (error) {
    throw new InspectUsageError(
      `--overlay ${path}: ${error instanceof Error ? error.message : String(error)}`,
    )
  }
  if (!isObject(parsed))
    throw new InspectUsageError(
      `--overlay ${path}: expected a JSON object of { "<path>": <patch> }`,
    )
  for (const key of Object.keys(parsed)) {
    if (!key.startsWith(INSPECT_API_PREFIX)) {
      throw new InspectUsageError(
        `--overlay ${path}: key ${JSON.stringify(key)} is not an ${INSPECT_API_PREFIX}* path`,
      )
    }
  }
  return { kind: 'overlay', path, patches: new Map(Object.entries(parsed)) }
}

function withOverlay(overlay: InspectOverlay, path: string, body: unknown): unknown {
  if (overlay.kind === 'none' || !overlay.patches.has(path)) return body
  return applyMergePatch(body, overlay.patches.get(path))
}

/** Canonical inspect path of a query (the CLI and the overlay keys address queries by it). */
export const inspectPath = (...segments: readonly string[]): string =>
  INSPECT_API_PREFIX + segments.map(s => encodeURIComponent(s)).join('/')

/** A resolved inspect query: `missing` when the body is a not-found / absent lookup. */
type InspectAnswer =
  | { readonly kind: 'answer'; readonly missing: boolean; readonly body: unknown }
  | { readonly kind: 'no_route' }
  | { readonly kind: 'bad_request'; readonly reason: string }

const MISSING_KINDS: ReadonlySet<unknown> = new Set(['not_found', 'session_absent', 'absent'])
function isMissing(body: unknown): boolean {
  if (!isObject(body)) return false
  if (MISSING_KINDS.has(body.kind)) return true
  return isObject(body.record) && MISSING_KINDS.has(body.record.kind)
}

function querySegments(
  sq: SessionQuery,
  segs: readonly string[],
  scratch: ScratchScope,
): InspectAnswer {
  const [root, id, leaf, ...rest] = segs
  if (root === 'runs' && id !== undefined) {
    if (leaf === 'summary' && rest.length === 0) return answer(sq.summary(id))
    if (leaf === 'timeline' && rest.length === 0) return answer(sq.timeline(id))
    if (leaf === 'why' && rest.length === 0) return answer(sq.why(id))
    if (leaf === 'exchanges' && rest.length === 1) return answer(sq.exchange(id, rest[0]!, scratch))
    if (leaf === 'diff' && rest.length === 2) return answer(sq.diff(id, rest[0]!, rest[1]!))
    return { kind: 'no_route' }
  }
  if (root === 'sessions' && id !== undefined) {
    const sessionId = parseSessionId(id)
    if (sessionId === null)
      return { kind: 'bad_request', reason: `invalid session id ${JSON.stringify(id)}` }
    if (leaf === undefined) return answer(sq.session(sessionId))
    if (leaf === 'turns' && rest.length === 1) {
      const turn = Number(rest[0])
      if (!Number.isSafeInteger(turn) || turn < 1) {
        return {
          kind: 'bad_request',
          reason: `turn must be a positive integer, got ${JSON.stringify(rest[0])}`,
        }
      }
      return answer(sq.turn(sessionId, turn))
    }
  }
  return { kind: 'no_route' }
}
const answer = (body: unknown): InspectAnswer => ({ kind: 'answer', missing: false, body })

/** Resolve one canonical inspect path through `SessionQuery`, then apply the in-memory overlay. */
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
  if (resolved.kind !== 'answer') return resolved
  const body = withOverlay(overlay, path, resolved.body)
  return { kind: 'answer', missing: isMissing(body), body }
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
}

interface InspectServer {
  readonly url: string
  readonly close: () => Promise<void>
}

const ROUTES = [
  'GET /api/inspect/capabilities',
  'GET /api/inspect/workspace',
  'GET /api/inspect/runs/:runId/summary',
  'GET /api/inspect/runs/:runId/timeline',
  'GET /api/inspect/runs/:runId/why',
  'GET /api/inspect/runs/:runId/exchanges/:exchangeId',
  'GET /api/inspect/runs/:runId/diff/:a/:b',
  'GET /api/inspect/sessions/:sessionId',
  'GET /api/inspect/sessions/:sessionId/turns/:turn',
] as const

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  const text = JSON.stringify(body)
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    'content-length': Buffer.byteLength(text),
  })
  res.end(text)
}

/** Start the read-only inspect server on `127.0.0.1:<port>` (`0` = ephemeral). */
export async function startInspectServer(options: InspectServeOptions): Promise<InspectServer> {
  assertInspectLoopbackHost(options.host)
  const runtime = initializeInspect(options.dataDir)
  const sq = createSessionQuery(options.dataDir)
  const scratch: ScratchScope = { kind: 'db_only' }
  let allowedHosts: ReadonlySet<string> = new Set()
  const capabilities = {
    enabled: true,
    mode: 'inspect-serve',
    readOnly: true,
    host: INSPECT_LOOPBACK_HOST,
    overlay:
      options.overlay.kind === 'overlay'
        ? { kind: 'overlay', path: options.overlay.path, keys: [...options.overlay.patches.keys()] }
        : { kind: 'none' },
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
    if (pathname === `${INSPECT_API_PREFIX}capabilities`) return sendJson(res, 200, capabilities)
    if (pathname === `${INSPECT_API_PREFIX}workspace`) {
      return sendJson(
        res,
        200,
        withOverlay(options.overlay, pathname, runtime.store.workspaceSummary()),
      )
    }
    const result = answerInspectPath(sq, pathname, scratch, options.overlay)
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
