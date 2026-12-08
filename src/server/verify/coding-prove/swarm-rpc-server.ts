/**
 * Slim authenticated NDJSON-over-Unix-socket + stdio-fallback RPC server (`layer: verify`, rank 5).
 *
 * Exposes three host-brokered namespaces to sandboxed worker sessions:
 *   - `http`  — brokered in-scope HTTP send (respecting persona jars + same-origin Origin parity)
 *   - `prove` — `prove.list` (dynamic kernel oracles) and `prove.run` (`CodingProveHost` 2-round verification)
 *   - `board` — `board.read` / `board.post` / `board.claim` via injected host board port
 *   - `ws`    — host-brokered WebSocket / GraphQL-over-WS conversation (`CodingProveHost.websocket`)
 *
 * Security invariants:
 *   - Per-worker bearer token authentication checked via `crypto.timingSafeEqual`;
 *   - `MAX_RPC_FRAME_BYTES` frame ceiling enforced on both socket buffering and `handleRpcLine`;
 *   - Owner-only `0o600` permissions on the Unix domain socket;
 *   - Exact credential-needle scrubbing before every reply leaves the host.
 */
import { chmodSync, existsSync, unlinkSync } from 'node:fs'
import { createServer, type Server, type Socket } from 'node:net'
import type {
  ProofScriptInput,
  ProofScriptOutcome,
  RuntimeHttpRequest,
  RuntimeHttpResponse,
} from '../../core/ports/kovo-scan-runtime.ts'
import { constantTimeStringEqual } from '../../safety-primitives.ts'
import type { CodingProveHost } from './prove-host.ts'

export const MAX_RPC_FRAME_BYTES = 1024 * 1024

export interface SwarmRpcBoardEntry {
  readonly id: string
  readonly author: string
  readonly kind: string
  readonly body: Readonly<Record<string, unknown>>
  readonly createdAtMs: number
}

export interface SwarmRpcBoardClaimResult {
  readonly claimed: boolean
  readonly key: string
  readonly owner: string
  readonly existingOwner?: string
}

export interface SwarmRpcBoardPort {
  read(opts?: {
    readonly sinceId?: string
    readonly kind?: string
  }): Promise<readonly SwarmRpcBoardEntry[]> | readonly SwarmRpcBoardEntry[]
  post(entry: {
    readonly author: string
    readonly kind: string
    readonly body: Readonly<Record<string, unknown>>
  }): Promise<SwarmRpcBoardEntry> | SwarmRpcBoardEntry
  claim(req: {
    readonly key: string
    readonly owner: string
  }): Promise<SwarmRpcBoardClaimResult> | SwarmRpcBoardClaimResult
}

export interface SwarmRpcHandlerDeps {
  /** Map of `workerId -> bearerToken` (at least one entry required; fail-closed if empty). */
  readonly workerTokens: Readonly<Record<string, string>>
  readonly sendHttp: (persona: string, req: RuntimeHttpRequest) => Promise<RuntimeHttpResponse>
  readonly proveHost: Pick<CodingProveHost, 'listOracles' | 'runProofScript'> &
    Partial<Pick<CodingProveHost, 'websocket'>>
  readonly board?: SwarmRpcBoardPort
  /** Extra credential values (cookies, API keys, auth headers) scrubbed from every RPC reply. */
  readonly credentialNeedles?: readonly string[]
  /** Maximum accepted NDJSON frame byte length (default `MAX_RPC_FRAME_BYTES`). */
  readonly maxFrameBytes?: number
  readonly onCounter?: (name: string, delta?: number) => void
}

export interface SwarmRpcServerOptions extends SwarmRpcHandlerDeps {
  readonly socketPath: string
}

interface RpcRequestEnvelope {
  readonly id?: string | number | null
  readonly workerId?: string
  readonly token?: string
  readonly auth?: string
  readonly method?: string
  readonly op?: string
  readonly action?: string
  readonly params?: Record<string, unknown>
}

interface RpcResponseEnvelope {
  readonly id: string | number | null
  readonly ok: boolean
  readonly result?: unknown
  readonly error?: {
    readonly code: string
    readonly message: string
  }
}

function scrubExactNeedles(text: string, needles: readonly string[]): string {
  let out = text
  for (const needle of needles) {
    if (out.includes(needle)) {
      out = out.split(needle).join('[REDACTED_CREDENTIAL]')
    }
  }
  return out
}

function extractBearerToken(env: RpcRequestEnvelope): string | null {
  const raw =
    typeof env.token === 'string' ? env.token : typeof env.auth === 'string' ? env.auth : null
  if (!raw) return null
  const trimmed = raw.trim()
  if (trimmed.length === 0) return null
  if (trimmed.toLowerCase().startsWith('bearer ')) {
    const stripped = trimmed.slice(7).trim()
    return stripped.length > 0 ? stripped : null
  }
  return trimmed
}

function resolveAuthenticatedWorker(
  env: RpcRequestEnvelope,
  tokenEntries: readonly (readonly [string, string])[],
): string | null {
  if (tokenEntries.length === 0) return null
  const supplied = extractBearerToken(env)
  if (!supplied) return null

  const requestedWorker =
    typeof env.workerId === 'string' && env.workerId.trim().length > 0 ? env.workerId.trim() : null

  if (requestedWorker !== null) {
    let matched = false
    for (const [workerId, expected] of tokenEntries) {
      if (workerId === requestedWorker && constantTimeStringEqual(supplied, expected)) {
        matched = true
      }
    }
    return matched ? requestedWorker : null
  }

  let matchedWorker: string | null = null
  for (const [workerId, expected] of tokenEntries) {
    if (constantTimeStringEqual(supplied, expected)) {
      matchedWorker = workerId
    }
  }
  return matchedWorker
}

function createInMemoryBoard(): SwarmRpcBoardPort {
  const entries: SwarmRpcBoardEntry[] = []
  const claims = new Map<string, string>()
  let seq = 0
  return {
    read(opts) {
      let startIdx = 0
      if (opts?.sinceId) {
        const idx = entries.findIndex(e => e.id === opts.sinceId)
        if (idx >= 0) startIdx = idx + 1
      }
      return entries.slice(startIdx).filter(e => !opts?.kind || e.kind === opts.kind)
    },
    post(entry) {
      const created: SwarmRpcBoardEntry = Object.freeze({
        id: `b${++seq}`,
        author: entry.author,
        kind: entry.kind,
        body: entry.body,
        createdAtMs: Date.now(),
      })
      entries.push(created)
      return created
    },
    claim(req) {
      const existing = claims.get(req.key)
      if (existing && existing !== req.owner) {
        return {
          claimed: false,
          key: req.key,
          owner: req.owner,
          existingOwner: existing,
        }
      }
      claims.set(req.key, req.owner)
      return { claimed: true, key: req.key, owner: req.owner }
    },
  }
}

function normalizeMethod(env: RpcRequestEnvelope): string {
  const rawMethod = typeof env.method === 'string' ? env.method.trim() : ''
  const rawOp = typeof env.op === 'string' ? env.op.trim() : ''
  const rawAction =
    typeof env.action === 'string'
      ? env.action.trim()
      : typeof env.params?.action === 'string'
        ? env.params.action.trim()
        : ''
  const base = rawMethod || rawOp
  if (!base) return ''
  if (base.includes('.')) return base
  if (base === 'http') return 'http.send'
  if (base === 'ws') return 'ws.send'
  if (rawAction) return `${base}.${rawAction}`
  return base
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === 'object' && !Array.isArray(v)
}

/**
 * Pure NDJSON line handler used by both Unix-socket `SwarmRpcServer` and stdio-mux fallback.
 * Always returns a single-line scrubbed JSON response (without trailing newline).
 */
export function createSwarmRpcLineHandler(
  deps: SwarmRpcHandlerDeps,
): (rawLine: string) => Promise<string> {
  const maxFrameBytes =
    typeof deps.maxFrameBytes === 'number' &&
    Number.isFinite(deps.maxFrameBytes) &&
    deps.maxFrameBytes > 0
      ? Math.floor(deps.maxFrameBytes)
      : MAX_RPC_FRAME_BYTES
  const tokenEntries: readonly (readonly [string, string])[] = Object.entries(deps.workerTokens)
    .filter(([k, v]) => k.trim().length > 0 && typeof v === 'string' && v.trim().length > 0)
    .map(([k, v]) => [k.trim(), v.trim()] as const)
  const board = deps.board ?? createInMemoryBoard()
  const scrubNeedles: readonly string[] = [
    ...new Set([
      ...tokenEntries.map(([, tok]) => tok),
      ...(deps.credentialNeedles ?? []).filter(s => typeof s === 'string' && s.length >= 4),
    ]),
  ].sort((a, b) => b.length - a.length)

  const serialize = (resp: RpcResponseEnvelope): string => {
    const raw = JSON.stringify(resp)
    return scrubNeedles.length > 0 ? scrubExactNeedles(raw, scrubNeedles) : raw
  }

  const errReply = (id: string | number | null, code: string, message: string): string => {
    deps.onCounter?.(`swarm_rpc.error.${code}`)
    return serialize({ id, ok: false, error: { code, message } })
  }

  return async function handleRpcLine(rawLine: string): Promise<string> {
    if (Buffer.byteLength(rawLine, 'utf8') > maxFrameBytes) {
      return errReply(null, 'frame_too_large', `RPC frame exceeds ${maxFrameBytes} byte ceiling`)
    }
    const trimmed = rawLine.trim()
    if (trimmed.length === 0) {
      return errReply(null, 'invalid_json', 'Empty RPC frame')
    }
    let parsed: unknown
    try {
      parsed = JSON.parse(trimmed) as unknown
    } catch {
      return errReply(null, 'invalid_json', 'Malformed JSON frame')
    }
    if (!isPlainObject(parsed)) {
      return errReply(null, 'invalid_request', 'RPC frame must be a JSON object')
    }
    const env = parsed as RpcRequestEnvelope
    const id: string | number | null =
      typeof env.id === 'string' || typeof env.id === 'number' ? env.id : null

    const workerId = resolveAuthenticatedWorker(env, tokenEntries)
    if (!workerId) {
      return errReply(id, 'unauthorized', 'Invalid or missing worker bearer token')
    }

    const method = normalizeMethod(env)
    const params = isPlainObject(env.params) ? env.params : {}
    deps.onCounter?.(`swarm_rpc.call.${method || 'unknown'}`)

    try {
      if (method === 'http.send') {
        const persona = typeof params.persona === 'string' ? params.persona.trim() : ''
        const httpMethod = typeof params.method === 'string' ? params.method : 'GET'
        const url = typeof params.url === 'string' ? params.url : ''
        if (!persona || !url) {
          return errReply(id, 'invalid_params', 'http.send requires persona and url strings')
        }
        const headers: Record<string, string> = {}
        if (isPlainObject(params.headers)) {
          for (const [k, v] of Object.entries(params.headers)) {
            if (typeof v === 'string') headers[k] = v
          }
        }
        const res = await deps.sendHttp(persona, {
          method: httpMethod,
          url,
          headers,
          ...(typeof params.body === 'string' ? { body: params.body } : {}),
          ...(typeof params.skipOrigin === 'boolean' ? { skipOrigin: params.skipOrigin } : {}),
        })
        return serialize({ id, ok: true, result: res })
      }

      if (method === 'prove.list') {
        return serialize({
          id,
          ok: true,
          result: { oracles: deps.proveHost.listOracles() },
        })
      }

      if (method === 'prove.run') {
        const oracle = typeof params.oracle === 'string' ? params.oracle.trim() : ''
        const script = typeof params.script === 'string' ? params.script : ''
        if (!oracle || !script) {
          return errReply(id, 'invalid_params', 'prove.run requires oracle and script strings')
        }
        const proveInput: ProofScriptInput = {
          oracle,
          script,
          ...(typeof params.hypothesis === 'string' ? { hypothesis: params.hypothesis } : {}),
          ...(typeof params.opId === 'string' ? { opId: params.opId } : {}),
          ...(typeof params.targetPath === 'string' ? { targetPath: params.targetPath } : {}),
          ...(typeof params.mode === 'string' ? { mode: params.mode } : {}),
          ...(typeof params.timeoutMs === 'number' ? { timeoutMs: params.timeoutMs } : {}),
          ...(isPlainObject(params.args) ? { args: params.args } : {}),
        }
        const outcome: ProofScriptOutcome = await deps.proveHost.runProofScript(proveInput)
        return serialize({ id, ok: true, result: outcome })
      }

      if (method === 'ws.send') {
        if (typeof params.url !== 'string' || params.url.length === 0) {
          return errReply(id, 'invalid_params', 'ws requires a url string')
        }
        if (!deps.proveHost.websocket) {
          return errReply(id, 'unavailable', 'ws requires a CodingProveHost WebSocket broker')
        }
        const outcome = await deps.proveHost.websocket({
          url: params.url,
          ...(typeof params.persona === 'string' ? { persona: params.persona } : {}),
          ...(typeof params.protocol === 'string' ? { protocol: params.protocol } : {}),
          ...(params.initMessage !== undefined ? { initMessage: params.initMessage } : {}),
          ...(params.subscribeMessage !== undefined
            ? { subscribeMessage: params.subscribeMessage }
            : {}),
          ...(typeof params.untilFirstNext === 'boolean'
            ? { untilFirstNext: params.untilFirstNext }
            : {}),
          ...(typeof params.timeoutMs === 'number' ? { timeoutMs: params.timeoutMs } : {}),
        })
        return serialize({ id, ok: true, result: outcome })
      }

      if (method === 'board.read') {
        const entries = await board.read({
          ...(typeof params.sinceId === 'string' ? { sinceId: params.sinceId } : {}),
          ...(typeof params.kind === 'string' ? { kind: params.kind } : {}),
        })
        return serialize({ id, ok: true, result: { entries } })
      }

      if (method === 'board.post') {
        const kind = typeof params.kind === 'string' ? params.kind.trim() : ''
        const body = isPlainObject(params.body) ? params.body : null
        if (!kind || !body) {
          return errReply(id, 'invalid_params', 'board.post requires kind string and body object')
        }
        const entry = await board.post({ author: workerId, kind, body })
        return serialize({ id, ok: true, result: { entry } })
      }

      if (method === 'board.claim') {
        const key = typeof params.key === 'string' ? params.key.trim() : ''
        if (!key) {
          return errReply(id, 'invalid_params', 'board.claim requires non-empty key string')
        }
        const claim = await board.claim({ key, owner: workerId })
        return serialize({ id, ok: true, result: claim })
      }

      return errReply(id, 'unknown_method', `Unsupported RPC method "${method}"`)
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err)
      return errReply(id, 'internal_error', msg)
    }
  }
}

export class SwarmRpcServer {
  readonly socketPath: string
  readonly maxFrameBytes: number
  readonly handleRpcLine: (rawLine: string) => Promise<string>
  private server: Server | null = null
  private readonly sockets = new Set<Socket>()

  constructor(opts: SwarmRpcServerOptions) {
    this.socketPath = opts.socketPath
    this.maxFrameBytes =
      typeof opts.maxFrameBytes === 'number' &&
      Number.isFinite(opts.maxFrameBytes) &&
      opts.maxFrameBytes > 0
        ? Math.floor(opts.maxFrameBytes)
        : MAX_RPC_FRAME_BYTES
    this.handleRpcLine = createSwarmRpcLineHandler(opts)
  }

  async listen(): Promise<string> {
    if (this.server) return this.socketPath
    if (existsSync(this.socketPath)) {
      try {
        unlinkSync(this.socketPath)
      } catch {
        // Ignore race if already removed.
      }
    }

    const srv = createServer(socket => this.attachSocket(socket))
    this.server = srv
    await new Promise<void>((resolve, reject) => {
      srv.once('error', reject)
      srv.listen(this.socketPath, () => {
        srv.removeListener('error', reject)
        try {
          chmodSync(this.socketPath, 0o600)
          resolve()
        } catch (err) {
          reject(err)
        }
      })
    })
    return this.socketPath
  }

  private attachSocket(socket: Socket): void {
    this.sockets.add(socket)
    let buf = Buffer.alloc(0)
    let chain: Promise<void> = Promise.resolve()

    const writeLine = (line: string): void => {
      if (!socket.destroyed && socket.writable) {
        socket.write(`${line}\n`)
      }
    }

    socket.on('data', (chunk: Buffer) => {
      if (buf.byteLength + chunk.byteLength > this.maxFrameBytes) {
        buf = Buffer.alloc(0)
        chain = chain.then(() => {
          writeLine(
            JSON.stringify({
              id: null,
              ok: false,
              error: {
                code: 'frame_too_large',
                message: `RPC frame exceeds ${this.maxFrameBytes} byte ceiling`,
              },
            }),
          )
          socket.end()
        })
        return
      }
      buf = Buffer.concat([buf, chunk])
      let nlIdx = buf.indexOf(0x0a)
      while (nlIdx !== -1) {
        const lineBuf = buf.subarray(0, nlIdx)
        buf = buf.subarray(nlIdx + 1)
        const lineStr = lineBuf.toString('utf8')
        chain = chain.then(async () => {
          const reply = await this.handleRpcLine(lineStr)
          writeLine(reply)
        })
        nlIdx = buf.indexOf(0x0a)
      }
    })

    socket.on('close', () => {
      this.sockets.delete(socket)
    })
    socket.on('error', () => {
      this.sockets.delete(socket)
    })
  }

  async close(): Promise<void> {
    for (const sock of this.sockets) {
      sock.destroy()
    }
    this.sockets.clear()
    const srv = this.server
    this.server = null
    if (srv) {
      await new Promise<void>(resolve => {
        srv.close(() => resolve())
      })
    }
    if (existsSync(this.socketPath)) {
      try {
        unlinkSync(this.socketPath)
      } catch {
        // Already removed.
      }
    }
  }
}

export function createSwarmRpcServer(opts: SwarmRpcServerOptions): SwarmRpcServer {
  return new SwarmRpcServer(opts)
}
