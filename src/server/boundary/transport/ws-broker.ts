/**
 * GraphQL-over-WebSocket subscription conversation (`graphql-ws` and `subscriptions-transport-ws`) for the
 * `RequestBroker` WebSocket pipeline.
 *
 * One authoritative path, no second wire client or admission path: `RequestBroker.probeWebsocket` admits
 * the target (scope, tier, rate-limit lease, DNS pin), injects host-owned persona headers, and stages the
 * plan on the `ws` wire; the `ws` Transport calls `runGraphqlWsExchange` over the existing pinned RFC 6455
 * `WebSocketSession`. Frames are returned pre-redaction and the broker's `redaction-projection` stage
 * scrubs them against the registered persona secrets, exactly like every other WebSocket exchange.
 *
 * Bounds are the broker-clamped wire options (`maxFrames`, `maxBytes`, `timeoutMs`); exhausting the frame
 * or byte budget fails closed (`frame_budget_exhausted` / `byte_budget_exhausted`) and counts the dropped
 * frames / bytes in the conversation summary instead of silently truncating.
 */
import type { BrokerWebsocketFrame } from './broker-ws.ts'
import type { PublicAddress } from './broker-types.ts'
import type { WebsocketWireOptions, WebsocketWireResult } from './spi.ts'
import { WebSocketSession } from './transport-websocket.ts'

/**
 * GraphQL-over-WebSocket dialects: `graphql-ws` (subprotocol `graphql-transport-ws`) and the legacy
 * `subscriptions-transport-ws` (subprotocol `graphql-ws`). Pure frame codec below.
 */
export type GraphqlWsDialect = 'graphql-ws' | 'subscriptions-transport-ws'

const GRAPHQL_WS_SUBPROTOCOL: Readonly<Record<GraphqlWsDialect, string>> = Object.freeze({
  'graphql-ws': 'graphql-transport-ws',
  'subscriptions-transport-ws': 'graphql-ws',
})

/** Client -> server GraphQL-over-WS frame intents. */
type GraphqlWsClientFrame =
  | { readonly kind: 'init'; readonly payload: Readonly<Record<string, unknown>> | null }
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
  if (frame.kind === 'init' && frame.payload !== null) {
    return JSON.stringify({ type, payload: frame.payload })
  }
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

const GRAPHQL_WS_DIALECTS: readonly GraphqlWsDialect[] = Object.freeze([
  'graphql-ws',
  'subscriptions-transport-ws',
])

export function isGraphqlWsDialect(value: unknown): value is GraphqlWsDialect {
  return typeof value === 'string' && (GRAPHQL_WS_DIALECTS as readonly string[]).includes(value)
}

/** WebSocket subprotocol a dialect must negotiate (`graphql-ws` speaks `graphql-transport-ws`). */
export function graphqlWsSubprotocol(dialect: GraphqlWsDialect): string {
  return GRAPHQL_WS_SUBPROTOCOL[dialect]
}

/** One subscription conversation staged on the broker `ws` wire (`BrokerWebsocketRequest.graphqlSubscription`). */
export interface GraphqlWsSubscriptionPlan {
  readonly dialect: GraphqlWsDialect
  readonly query: string
  readonly variables?: Readonly<Record<string, unknown>>
  readonly operationName?: string
  /** Send the client `complete` after the first delivered `next` instead of awaiting the server `complete`. */
  readonly untilFirstNext?: boolean
  /** `connection_init` payload object (e.g. connection params); omitted -> a bare `{ type }` init frame. */
  readonly initPayload?: Readonly<Record<string, unknown>>
}

export type GraphqlWsConversationOutcome =
  | 'completed'
  | 'error'
  | 'upgrade_rejected'
  | 'subprotocol_rejected'
  | 'ack_missing'
  | 'connection_error'
  | 'timeout'
  | 'closed'
  | 'frame_budget_exhausted'
  | 'byte_budget_exhausted'

/** Structured conversation result surfaced on `BrokerWebsocketResult.graphqlWs`. */
export interface GraphqlWsConversationSummary {
  readonly dialect: GraphqlWsDialect
  readonly outcome: GraphqlWsConversationOutcome
  /** `connection_ack` received (the endpoint speaks the dialect and admitted the `connection_init`). */
  readonly acked: boolean
  /** Number of `next` (legacy `data`) payloads delivered before termination. */
  readonly nextCount: number
  /** Raw frames / bytes NOT recorded because the broker frame or byte budget was exhausted (fail-closed). */
  readonly truncatedFrames: number
  readonly truncatedBytes: number
}

/** Client frames the conversation will send, for request admission (destructive-content denylist). */
export function graphqlWsAdmissionFrames(plan: GraphqlWsSubscriptionPlan): string[] {
  return [
    encodeGraphqlWsFrame(plan.dialect, { kind: 'init', payload: plan.initPayload ?? null }),
    encodeGraphqlWsFrame(plan.dialect, {
      kind: 'subscribe',
      id: '1',
      payload: subscribePayload(plan),
    }),
  ].filter((frame): frame is string => frame !== null)
}

function subscribePayload(plan: GraphqlWsSubscriptionPlan): Record<string, unknown> {
  return {
    query: plan.query,
    ...(plan.variables !== undefined ? { variables: plan.variables } : {}),
    ...(plan.operationName !== undefined ? { operationName: plan.operationName } : {}),
  }
}

type BudgetExhausted = 'frame_budget_exhausted' | 'byte_budget_exhausted'

/** Bounded raw frame log (pre-redaction; the broker `redaction-projection` stage scrubs it). */
class FrameLog {
  readonly frames: BrokerWebsocketFrame[] = []
  private bytes = 0
  truncatedFrames = 0
  truncatedBytes = 0

  private readonly maxFrames: number
  private readonly maxBytes: number

  constructor(maxFrames: number, maxBytes: number) {
    this.maxFrames = maxFrames
    this.maxBytes = maxBytes
  }

  /** Returns the exhausted budget (caller fails closed) or `null` when the frame was recorded. */
  record(direction: 'sent' | 'received', text: string, timestamp: number): BudgetExhausted | null {
    const bytes = Buffer.byteLength(text)
    const exhausted: BudgetExhausted | null =
      this.frames.length >= this.maxFrames
        ? 'frame_budget_exhausted'
        : this.bytes + bytes > this.maxBytes
          ? 'byte_budget_exhausted'
          : null
    if (exhausted) {
      this.truncatedFrames += 1
      this.truncatedBytes += bytes
      return exhausted
    }
    this.bytes += bytes
    this.frames.push({ direction, opcode: 'text', data: text, bytes, timestamp })
    return null
  }
}

interface ConversationState {
  outcome: GraphqlWsConversationOutcome
  acked: boolean
  nextCount: number
}

/**
 * `connection_init` -> `connection_ack` -> `subscribe` -> `next`* -> `complete` over an accepted session.
 * The deadline is the broker wire deadline; on abort the session is closed and the outcome is `timeout`.
 */
async function converse(
  session: WebSocketSession,
  plan: GraphqlWsSubscriptionPlan,
  log: FrameLog,
  deadline: AbortSignal,
  timeoutMs: number,
): Promise<ConversationState> {
  const { dialect } = plan
  const state: ConversationState = { outcome: 'closed', acked: false, nextCount: 0 }
  const endsAt = Date.now() + timeoutMs
  const send = async (frame: GraphqlWsClientFrame): Promise<BudgetExhausted | null> => {
    const text = encodeGraphqlWsFrame(dialect, frame)
    if (text === null || !session.isOpen) return null
    const exhausted = log.record('sent', text, Date.now())
    if (exhausted) return exhausted
    await session.sendText(text)
    return null
  }
  const stopped = (): GraphqlWsConversationOutcome =>
    deadline.aborted || Date.now() >= endsAt ? 'timeout' : 'closed'
  const read = async (): Promise<GraphqlWsServerKind | GraphqlWsConversationOutcome> => {
    for (;;) {
      if (deadline.aborted) return 'timeout'
      const remaining = endsAt - Date.now()
      if (remaining <= 0) return 'timeout'
      const message = await session.nextMessage(remaining)
      if (!message) return stopped()
      const exhausted = log.record('received', message.text, message.timestamp)
      if (exhausted) return exhausted
      const frame = decodeGraphqlWsFrame(dialect, message.text)
      if (frame.kind === 'ping') {
        const pongExhausted = await send({ kind: 'pong' })
        if (pongExhausted) return pongExhausted
        continue
      }
      if (frame.kind === 'keepalive') continue
      return frame.kind
    }
  }
  const finish = (outcome: GraphqlWsConversationOutcome): ConversationState => {
    state.outcome = outcome
    return state
  }

  const initExhausted = await send({ kind: 'init', payload: plan.initPayload ?? null })
  if (initExhausted) return finish(initExhausted)
  const ack = await read()
  if (ack !== 'ack') {
    return finish(
      ack === 'connection_error' ? 'connection_error' : isTerminal(ack) ? ack : 'ack_missing',
    )
  }
  state.acked = true
  const id = '1'
  const subExhausted = await send({ kind: 'subscribe', id, payload: subscribePayload(plan) })
  if (subExhausted) return finish(subExhausted)
  for (;;) {
    const kind = await read()
    if (kind === 'next') {
      state.nextCount += 1
      if (plan.untilFirstNext) {
        await send({ kind: 'complete', id })
        return finish('completed')
      }
      continue
    }
    if (kind === 'complete') {
      await send({ kind: 'terminate' })
      return finish('completed')
    }
    if (kind === 'error' || kind === 'connection_error') return finish(kind)
    if (isTerminal(kind)) {
      if (kind === 'timeout' || kind === 'closed') await send({ kind: 'complete', id })
      return finish(kind)
    }
    return finish('error')
  }
}

const TERMINAL_OUTCOMES: ReadonlySet<string> = new Set<GraphqlWsConversationOutcome>([
  'timeout',
  'closed',
  'frame_budget_exhausted',
  'byte_budget_exhausted',
])

function isTerminal(v: string): v is GraphqlWsConversationOutcome {
  return TERMINAL_OUTCOMES.has(v)
}

/**
 * `ws` Transport entry for a staged GraphQL-over-WS plan: upgrade on the broker-pinned address with the
 * broker-assembled headers (persona credentials + Origin), run one bounded conversation, tear down.
 * Frames are returned pre-redaction (the broker `redaction-projection` stage scrubs them).
 */
export async function runGraphqlWsExchange(
  url: URL,
  address: PublicAddress,
  options: WebsocketWireOptions,
  plan: GraphqlWsSubscriptionPlan,
  deadline: AbortSignal,
): Promise<WebsocketWireResult> {
  const subprotocol = graphqlWsSubprotocol(plan.dialect)
  const session = await WebSocketSession.connect(url, address, {
    headers: options.headers,
    subprotocols: [subprotocol],
    rejectUnauthorized: options.rejectUnauthorized,
    timeoutMs: options.timeoutMs,
    signal: deadline,
  })
  const onAbort = (): void => session.close(1000, 'deadline')
  deadline.addEventListener('abort', onAbort, { once: true })
  const log = new FrameLog(options.maxFrames * 2, options.maxBytes)
  const summary = (s: ConversationState): GraphqlWsConversationSummary => ({
    dialect: plan.dialect,
    outcome: s.outcome,
    acked: s.acked,
    nextCount: s.nextCount,
    truncatedFrames: log.truncatedFrames,
    truncatedBytes: log.truncatedBytes,
  })
  try {
    const hs = session.handshake
    const base = {
      connected: hs.accepted,
      upgradeStatus: hs.status,
      upgradeHeaders: hs.headers,
      subprotocol: hs.subprotocol,
    }
    // Read at return time: the server's close frame (e.g. `4401`/`4403` init rejection) lands mid-conversation.
    const closed = () => ({
      closeCode: session.closeInfo.code,
      closeReason: session.closeInfo.reason,
    })
    if (!hs.accepted) {
      const s = { outcome: 'upgrade_rejected' as const, acked: false, nextCount: 0 }
      return {
        ...base,
        ...closed(),
        frames: [],
        error: `WebSocket upgrade rejected (status ${hs.status}).`,
        graphqlWs: summary(s),
      }
    }
    if (hs.subprotocol !== subprotocol) {
      const s = { outcome: 'subprotocol_rejected' as const, acked: false, nextCount: 0 }
      return { ...base, ...closed(), frames: [], error: null, graphqlWs: summary(s) }
    }
    const state = deadline.aborted
      ? { outcome: 'timeout' as const, acked: false, nextCount: 0 }
      : await converse(session, plan, log, deadline, options.timeoutMs)
    return { ...base, ...closed(), frames: log.frames, error: null, graphqlWs: summary(state) }
  } finally {
    deadline.removeEventListener('abort', onAbort)
    session.close()
  }
}
