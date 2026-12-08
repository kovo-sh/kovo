/**
 * Host-brokered GraphQL-over-WebSocket contract-verification transport (`graphql-ws` and
 * `subscriptions-transport-ws`).
 *
 * One authoritative path, no second wire client: scope + SSRF admission goes through the egress
 * gateway's `resolveAndValidateHost` (the `ws:`/`wss:` target maps to `http:`/`https:` and must match
 * `allowedOrigins` exactly; loopback/private resolutions fail closed unless the policy allows them),
 * and the upgrade + frames ride the existing pinned RFC 6455 `WebSocketSession`.
 *
 * Credential custody: host-owned persona headers / cookie are injected on the upgrade together with
 * a same-origin `Origin`, and an optional init payload is injected into `connection_init`. Raw
 * credential values never leave this module: every recorded frame is scrubbed against the
 * registered persona needles PLUS needles derived from the injected credential itself, then
 * truncated to a bounded preview. `AbortSignal` + `close()` tear the socket down deterministically.
 */
import type { NamedSecret } from '../../redact.ts'
import { redact } from '../../redact.ts'
import { decodeWsResponse } from '../../protocol/codecs/jsonrpc-ws.ts'
import type { SemanticOutcome } from '../../protocol/operation-ir.ts'
import { EgressDeniedError, type EgressPolicy, resolveAndValidateHost } from '../egress/gateway.ts'
import { WebSocketSession } from './transport-websocket.ts'

/**
 * GraphQL-over-WebSocket dialects: `graphql-ws` (subprotocol `graphql-transport-ws`) and the legacy
 * `subscriptions-transport-ws` (subprotocol `graphql-ws`). Module-private pure frame codec.
 */
export type GraphqlWsDialect = 'graphql-ws' | 'subscriptions-transport-ws'

const GRAPHQL_WS_SUBPROTOCOL: Readonly<Record<GraphqlWsDialect, string>> = Object.freeze({
  'graphql-ws': 'graphql-transport-ws',
  'subscriptions-transport-ws': 'graphql-ws',
})

/** Client -> server GraphQL-over-WS frame intents. */
type GraphqlWsClientFrame =
  | { readonly kind: 'init'; readonly payload?: Record<string, unknown> }
  | { readonly kind: 'subscribe'; readonly id: string; readonly payload: Record<string, unknown> }
  | { readonly kind: 'complete'; readonly id: string }
  | { readonly kind: 'pong' }
  | { readonly kind: 'terminate' }

/** Server -> client frame kinds, dialect-normalized (`next` covers legacy `data`, `keepalive` covers `ka`). */
type GraphqlWsServerKind =
  | 'ack'
  | 'next'
  | 'error'
  | 'complete'
  | 'ping'
  | 'keepalive'
  | 'connection_error'
  | 'unknown'

interface GraphqlWsServerFrame {
  readonly kind: GraphqlWsServerKind
  readonly type: string | null
  readonly id: string | null
  readonly payload: unknown
}

const GRAPHQL_WS_CLIENT_TYPES: Readonly<
  Record<GraphqlWsDialect, Readonly<Record<GraphqlWsClientFrame['kind'], string | null>>>
> = {
  'graphql-ws': {
    init: 'connection_init',
    subscribe: 'subscribe',
    complete: 'complete',
    pong: 'pong',
    terminate: null,
  },
  'subscriptions-transport-ws': {
    init: 'connection_init',
    subscribe: 'start',
    complete: 'stop',
    pong: null,
    terminate: 'connection_terminate',
  },
}

const GRAPHQL_WS_SERVER_KINDS: Readonly<
  Record<GraphqlWsDialect, Readonly<Record<string, GraphqlWsServerKind>>>
> = {
  'graphql-ws': {
    connection_ack: 'ack',
    next: 'next',
    error: 'error',
    complete: 'complete',
    ping: 'ping',
    pong: 'keepalive',
  },
  'subscriptions-transport-ws': {
    connection_ack: 'ack',
    data: 'next',
    error: 'error',
    complete: 'complete',
    ka: 'keepalive',
    connection_error: 'connection_error',
  },
}

/** Encode a client frame as wire text; `null` when the dialect has no such frame (e.g. legacy `pong`). */
function encodeGraphqlWsFrame(
  dialect: GraphqlWsDialect,
  frame: GraphqlWsClientFrame,
): string | null {
  const type = GRAPHQL_WS_CLIENT_TYPES[dialect][frame.kind]
  if (type === null) return null
  if (frame.kind === 'subscribe')
    return JSON.stringify({ id: frame.id, type, payload: frame.payload })
  if (frame.kind === 'complete') return JSON.stringify({ id: frame.id, type })
  if (frame.kind === 'init' && frame.payload !== undefined)
    return JSON.stringify({ type, payload: frame.payload })
  return JSON.stringify({ type })
}

/** Decode one server text frame; non-JSON or unknown frame types fail closed to `unknown`. */
function decodeGraphqlWsFrame(dialect: GraphqlWsDialect, text: string): GraphqlWsServerFrame {
  let parsed: unknown
  try {
    parsed = JSON.parse(text)
  } catch {
    return { kind: 'unknown', type: null, id: null, payload: undefined }
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return { kind: 'unknown', type: null, id: null, payload: undefined }
  }
  const rec = parsed as Record<string, unknown>
  const type = typeof rec.type === 'string' ? rec.type : null
  const kind =
    type !== null && Object.hasOwn(GRAPHQL_WS_SERVER_KINDS[dialect], type)
      ? GRAPHQL_WS_SERVER_KINDS[dialect][type]!
      : 'unknown'
  const id = typeof rec.id === 'string' || typeof rec.id === 'number' ? String(rec.id) : null
  return { kind, type, id, payload: rec.payload }
}

/** Physical per-frame preview bound (bytes of scrubbed text kept per recorded frame). */
const WS_BROKER_PREVIEW_BYTES = 2 * 1024
/** Physical bound on the total raw frame bytes one conversation may record before failing closed. */
const WS_BROKER_FRAME_LOG_BYTES = 256 * 1024
/** Physical wall-clock bound for one subscription conversation (upgrade through teardown). */
const WS_BROKER_CONVERSATION_MS = 20_000

/** Host-owned persona credential (resolved from the custody vault; never worker-supplied). */
export interface WsPersonaCredential {
  /** Upgrade headers such as `authorization` (host-owned, so `Authorization`/`Cookie` are allowed). */
  readonly headers?: Readonly<Record<string, string>>
  readonly cookie?: string
  /** Injected verbatim as the `connection_init` payload (e.g. `{ authToken }`). */
  readonly initPayload?: Readonly<Record<string, unknown>>
}

export interface WsBrokerOptions {
  /** `http(s)://host[:port]` origins in scope; the `ws(s)://` target must match one exactly. */
  readonly allowedOrigins: readonly string[]
  /** Loopback / private allowances + injectable resolver, forwarded to the egress gateway policy. */
  readonly egress?: Pick<
    EgressPolicy,
    | 'allowLocalLab'
    | 'allowedLoopbackOnlyHosts'
    | 'allowedPrivateHosts'
    | 'resolveHost'
    | 'rejectUnauthorized'
  >
  /** Registered persona secret needles (e.g. `personaSecrets(grant.personas)`). */
  readonly secrets?: readonly NamedSecret[]
}

export interface WsSubscriptionRequest {
  readonly target: string
  readonly dialect: GraphqlWsDialect
  readonly query: string
  readonly variables?: Readonly<Record<string, unknown>>
  readonly operationName?: string
  readonly credential?: WsPersonaCredential
  readonly signal?: AbortSignal
  readonly timeoutMs?: number
}

export type WsRecordedStatus = 'sent' | SemanticOutcome

export interface WsRecordedFrame {
  readonly direction: 'sent' | 'received'
  readonly type: string | null
  readonly status: WsRecordedStatus
  readonly payloadPreview: string
  readonly timestampMs: number
}

export type WsConversationOutcome =
  | 'completed'
  | 'error'
  | 'upgrade_rejected'
  | 'ack_missing'
  | 'connection_error'
  | 'timeout'
  | 'aborted'
  | 'closed'
  | 'byte_budget_exhausted'

export interface WsSubscriptionResult {
  readonly httpOrigin: string
  readonly subprotocol: string | null
  readonly upgradeStatus: number | null
  readonly outcome: WsConversationOutcome
  /** Number of `next` (legacy `data`) payloads delivered before termination. */
  readonly nextCount: number
  readonly frames: readonly WsRecordedFrame[]
  /** Raw frame bytes that were NOT recorded because the frame-log byte budget was exhausted. */
  readonly truncatedBytes: number
}

interface GraphqlWsHandshake {
  readonly url: URL
  readonly httpOrigin: string
  readonly subprotocols: string[]
  readonly headers: Record<string, string>
  readonly initFrame: string
  readonly secrets: NamedSecret[]
}

const SCHEME_MAP: Readonly<Record<string, string>> = { 'ws:': 'http:', 'wss:': 'https:' }

/** Leaves of the credential become scrub needles so redaction never depends on caller registration. */
function credentialNeedles(credential: WsPersonaCredential | undefined): NamedSecret[] {
  if (!credential) return []
  const values: string[] = []
  const visit = (v: unknown): void => {
    if (typeof v === 'string') values.push(v)
    else if (Array.isArray(v)) v.forEach(visit)
    else if (v !== null && typeof v === 'object') Object.values(v).forEach(visit)
  }
  visit(credential.headers)
  visit(credential.initPayload)
  if (credential.cookie) {
    values.push(credential.cookie)
    for (const pair of credential.cookie.split(';')) {
      const eq = pair.indexOf('=')
      if (eq > 0) values.push(pair.slice(eq + 1).trim())
    }
  }
  for (const v of Object.values(credential.headers ?? {})) {
    const space = v.indexOf(' ')
    if (space > 0) values.push(v.slice(space + 1).trim())
  }
  return [...new Set(values)]
    .filter(v => v.length >= 4)
    .map(value => ({ value, placeholder: '[persona:ws-credential]' }))
}

/** Map + scope-check the target and assemble upgrade headers and the `connection_init` frame. */
function buildGraphqlWsHandshake(
  request: WsSubscriptionRequest,
  options: WsBrokerOptions,
): GraphqlWsHandshake {
  let wsUrl: URL
  try {
    wsUrl = new URL(request.target)
  } catch {
    throw new EgressDeniedError('invalid_url', 'WebSocket target is not a valid URL.')
  }
  const httpScheme = SCHEME_MAP[wsUrl.protocol]
  if (!httpScheme) {
    throw new EgressDeniedError('scheme_blocked', `Unsupported WebSocket scheme ${wsUrl.protocol}.`)
  }
  const url = new URL(wsUrl.href.replace(/^wss?:/, httpScheme))
  const credential = request.credential
  const headers: Record<string, string> = { ...(credential?.headers ?? {}) }
  for (const name of Object.keys(headers)) {
    if (name.toLowerCase() === 'origin') delete headers[name]
  }
  headers.origin = url.origin
  if (credential?.cookie && !Object.keys(headers).some(k => k.toLowerCase() === 'cookie')) {
    headers.cookie = credential.cookie
  }
  const init: GraphqlWsClientFrame = credential?.initPayload
    ? { kind: 'init', payload: { ...credential.initPayload } }
    : { kind: 'init' }
  return {
    url,
    httpOrigin: url.origin,
    subprotocols: [GRAPHQL_WS_SUBPROTOCOL[request.dialect]],
    headers,
    initFrame: encodeGraphqlWsFrame(request.dialect, init) ?? '',
    secrets: [...(options.secrets ?? []), ...credentialNeedles(credential)],
  }
}

function previewBytes(text: string): string {
  const buf = Buffer.from(text, 'utf8')
  return buf.length <= WS_BROKER_PREVIEW_BYTES
    ? text
    : `${buf.subarray(0, WS_BROKER_PREVIEW_BYTES).toString('utf8')}…`
}

/** Per-conversation frame log: scrubs before truncating so a cut can never expose a needle prefix. */
class FrameLog {
  readonly frames: WsRecordedFrame[] = []
  recordedBytes = 0
  truncatedBytes = 0
  private readonly secrets: readonly NamedSecret[]

  constructor(secrets: readonly NamedSecret[]) {
    this.secrets = secrets
  }

  /** Returns `false` once the byte budget is exhausted (caller fails closed). */
  record(
    direction: 'sent' | 'received',
    raw: string,
    type: string | null,
    status: WsRecordedStatus,
  ): boolean {
    const bytes = Buffer.byteLength(raw)
    if (this.recordedBytes + bytes > WS_BROKER_FRAME_LOG_BYTES) {
      this.truncatedBytes += bytes
      return false
    }
    this.recordedBytes += bytes
    const payloadPreview = previewBytes(redact(raw, this.secrets))
    this.frames.push({ direction, type, status, payloadPreview, timestampMs: Date.now() })
    return true
  }
}

function receivedStatus(text: string): SemanticOutcome {
  let json: unknown
  try {
    json = JSON.parse(text)
  } catch {
    json = undefined
  }
  return decodeWsResponse({ status: 101, headers: {}, bodyText: text, json }).outcome
}

/**
 * Host-side GraphQL-over-WS broker. One instance may run several conversations; `close()` tears
 * down every live session it opened (tracked in a per-instance set that empties on completion).
 */
export class WsBroker {
  private readonly live = new Set<WebSocketSession>()
  private readonly options: WsBrokerOptions

  constructor(options: WsBrokerOptions) {
    this.options = options
  }

  /** `connection_init` -> `connection_ack` -> `subscribe` -> `next`* -> `complete` round trip. */
  async subscribe(request: WsSubscriptionRequest): Promise<WsSubscriptionResult> {
    const handshake = buildGraphqlWsHandshake(request, this.options)
    const deadline = AbortSignal.timeout(
      Math.min(request.timeoutMs ?? WS_BROKER_CONVERSATION_MS, WS_BROKER_CONVERSATION_MS),
    )
    const signal = request.signal ? AbortSignal.any([request.signal, deadline]) : deadline
    const log = new FrameLog(handshake.secrets)
    const base = { httpOrigin: handshake.httpOrigin }
    const finish = (
      outcome: WsConversationOutcome,
      extra: {
        subprotocol?: string | null
        upgradeStatus?: number | null
        nextCount?: number
      } = {},
    ): WsSubscriptionResult => ({
      ...base,
      subprotocol: extra.subprotocol ?? null,
      upgradeStatus: extra.upgradeStatus ?? null,
      outcome,
      nextCount: extra.nextCount ?? 0,
      frames: log.frames,
      truncatedBytes: log.truncatedBytes,
    })
    if (signal.aborted) return finish(request.signal?.aborted ? 'aborted' : 'timeout')

    const policy: EgressPolicy = {
      ...(this.options.egress ?? {}),
      allowedOrigins: this.options.allowedOrigins,
    }
    const { addresses } = await resolveAndValidateHost(handshake.url, policy, 'GET')
    const pinned = addresses[0]!
    const session = await WebSocketSession.connect(handshake.url, pinned, {
      headers: handshake.headers,
      subprotocols: handshake.subprotocols,
      rejectUnauthorized: this.options.egress?.rejectUnauthorized ?? true,
      timeoutMs: WS_BROKER_CONVERSATION_MS,
    })
    this.live.add(session)
    const onAbort = (): void => session.close(1000, 'aborted')
    signal.addEventListener('abort', onAbort, { once: true })
    const meta = {
      subprotocol: session.handshake.subprotocol,
      upgradeStatus: session.handshake.status,
    }
    try {
      if (!session.handshake.accepted) return finish('upgrade_rejected', meta)
      if (signal.aborted) return finish(request.signal?.aborted ? 'aborted' : 'timeout', meta)
      const outcome = await this.converse(session, request, handshake, log, signal)
      return finish(outcome.outcome, { ...meta, nextCount: outcome.nextCount })
    } finally {
      signal.removeEventListener('abort', onAbort)
      session.close()
      this.live.delete(session)
    }
  }

  /** Tear down every in-flight session (zero hanging sockets). */
  close(): void {
    for (const session of this.live) session.close(1001, 'broker closed')
    this.live.clear()
  }

  private async converse(
    session: WebSocketSession,
    request: WsSubscriptionRequest,
    handshake: GraphqlWsHandshake,
    log: FrameLog,
    signal: AbortSignal,
  ): Promise<{ outcome: WsConversationOutcome; nextCount: number }> {
    const { dialect } = request
    const send = async (frame: GraphqlWsClientFrame): Promise<boolean> => {
      const text = encodeGraphqlWsFrame(dialect, frame)
      if (text === null) return true
      if (!log.record('sent', text, JSON.parse(text).type ?? null, 'sent')) return false
      await session.sendText(text)
      return true
    }
    const stopped = (): WsConversationOutcome =>
      request.signal?.aborted ? 'aborted' : signal.aborted ? 'timeout' : 'closed'
    let nextCount = 0
    const read = async (): Promise<GraphqlWsServerKind | WsConversationOutcome> => {
      for (;;) {
        if (signal.aborted) return stopped()
        const message = await session.nextMessage(WS_BROKER_CONVERSATION_MS)
        if (!message) return stopped()
        const frame = decodeGraphqlWsFrame(dialect, message.text)
        if (!log.record('received', message.text, frame.type, receivedStatus(message.text))) {
          return 'byte_budget_exhausted'
        }
        if (frame.kind === 'ping') {
          if (!(await send({ kind: 'pong' }))) return 'byte_budget_exhausted'
          continue
        }
        if (frame.kind === 'keepalive') continue
        return frame.kind
      }
    }

    if (!log.record('sent', handshake.initFrame, 'connection_init', 'sent')) {
      return { outcome: 'byte_budget_exhausted', nextCount }
    }
    await session.sendText(handshake.initFrame)
    const ack = await read()
    if (ack !== 'ack') {
      const outcome: WsConversationOutcome =
        ack === 'connection_error' ? 'connection_error' : isOutcome(ack) ? ack : 'ack_missing'
      return { outcome, nextCount }
    }
    const id = '1'
    const payload: Record<string, unknown> = {
      query: request.query,
      ...(request.variables !== undefined ? { variables: request.variables } : {}),
      ...(request.operationName !== undefined ? { operationName: request.operationName } : {}),
    }
    if (!(await send({ kind: 'subscribe', id, payload })))
      return { outcome: 'byte_budget_exhausted', nextCount }
    for (;;) {
      const kind = await read()
      if (kind === 'next') {
        nextCount += 1
        continue
      }
      if (kind === 'complete') {
        await send({ kind: 'terminate' })
        return { outcome: 'completed', nextCount }
      }
      if (kind === 'error' || kind === 'connection_error')
        return { outcome: kind === 'error' ? 'error' : kind, nextCount }
      if (isOutcome(kind)) {
        if (kind !== 'byte_budget_exhausted' && session.isOpen) await send({ kind: 'complete', id })
        return { outcome: kind, nextCount }
      }
      return { outcome: 'error', nextCount }
    }
  }
}

const CONVERSATION_OUTCOMES: ReadonlySet<string> = new Set<WsConversationOutcome>([
  'timeout',
  'aborted',
  'closed',
  'byte_budget_exhausted',
])

function isOutcome(v: string): v is WsConversationOutcome {
  return CONVERSATION_OUTCOMES.has(v)
}
