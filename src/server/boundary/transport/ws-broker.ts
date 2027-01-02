// @closed-union
/**
 * GraphQL-over-WebSocket subscription conversation (`graphql-ws` and `subscriptions-transport-ws`) for the
 * `RequestBroker` WebSocket pipeline.
 *
 * One authoritative path, no second wire client or admission path: `RequestBroker.probeWebsocket` admits
 * the target (scope, tier, rate-limit lease, DNS pin), injects host-owned persona headers, and stages the
 * plan on the `ws` wire; the `ws` Transport calls `runGraphqlWsExchange` over the broker's one live
 * {@link BrokerWsSession} (C107: the same session the raw probe scripts), so every client frame enters the origin
 * quiesce gate and lands on the live Plane-1 timeline. Frames are returned pre-redaction and the broker's
 * `redaction-projection` stage scrubs them against the registered persona secrets, exactly like every other
 * WebSocket exchange. Conversation frames carry no host-minted correlation nonce (the dialect's `connection_init`
 * has no echoable slot), so each keeps its origin mutation window open until close (fail closed).
 *
 * Bounds are the broker-clamped wire options (`maxFrames`, `maxBytes`, `timeoutMs`); exhausting the frame
 * or byte budget fails closed (a `cut` {@link GraphqlWsEnd}) and counts the dropped frames / bytes in the
 * conversation summary instead of silently truncating. A frame RFC 6455 or the dialect forbids ends it as a
 * `server_error` with the reason in the result `error`. Either way the frames read so far are returned.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { PublicAddress } from './broker-types.ts'
import { BrokerWsSession } from './broker-ws-session.ts'
import type { WebsocketWireOptions, WebsocketWireResult } from './spi.ts'
import {
  type FrameLog,
  wsNegotiatedSubprotocolOf,
  wsUpgradeErrorOf,
} from './transport-websocket.ts'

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

/** GraphQL-over-WS message `type` of a JSON text frame (`connection_init` / `connection_ack` gating); else `null`. */
export function graphqlWsFrameType(text: string): string | null {
  try {
    const parsed: unknown = JSON.parse(text)
    const type =
      parsed !== null && typeof parsed === 'object' ? (parsed as { type?: unknown }).type : null
    return typeof type === 'string' ? type : null
  } catch {
    return null
  }
}

const GRAPHQL_WS_DIALECTS: Readonly<Record<GraphqlWsDialect, true>> = {
  'graphql-ws': true,
  'subscriptions-transport-ws': true,
}

export function isGraphqlWsDialect(value: unknown): value is GraphqlWsDialect {
  return typeof value === 'string' && Object.hasOwn(GRAPHQL_WS_DIALECTS, value)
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

/** Why a conversation ended. Only `server_complete` shows every event the operation will ever send. */
export type GraphqlWsEnd =
  | { readonly kind: 'server_complete' }
  /** The client stopped a still-running operation (`untilFirstNext`): later events are unseen. */
  | { readonly kind: 'client_stop'; readonly after: 'first_next' }
  /** A broker bound stopped the capture. */
  | { readonly kind: 'cut'; readonly by: 'duration_window' | 'event_budget' | 'byte_budget' }
  /** `server_error` includes a frame the dialect or RFC 6455 does not allow there; `socket_closed` came before any `complete`. */
  | { readonly kind: 'server_error' | 'connection_error' | 'socket_closed' }
  /** No subscription was sent. */
  | {
      readonly kind: 'not_started'
      readonly why: 'upgrade_rejected' | 'subprotocol_rejected' | 'ack_missing'
    }

/** Structured conversation result surfaced on `BrokerWebsocketResult.graphqlWs`. */
export interface GraphqlWsConversationSummary {
  readonly dialect: GraphqlWsDialect
  readonly end: GraphqlWsEnd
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

type CutEnd = Extract<GraphqlWsEnd, { readonly kind: 'cut' }>
type BudgetExhausted = NonNullable<ReturnType<FrameLog['record']>>

const DEADLINE_CUT: CutEnd = { kind: 'cut', by: 'duration_window' }
const BUDGET_CUTS: Readonly<Record<BudgetExhausted, CutEnd>> = {
  frame_budget_exhausted: { kind: 'cut', by: 'event_budget' },
  byte_budget_exhausted: { kind: 'cut', by: 'byte_budget' },
}

/** One read: the next conversation frame, or why there is none. */
type ConversationRead =
  | { readonly kind: 'frame'; readonly frame: GraphqlWsServerKind }
  | { readonly kind: 'ended'; readonly end: GraphqlWsEnd }

interface ConversationState {
  readonly end: GraphqlWsEnd
  readonly acked: boolean
  readonly nextCount: number
  /** The server frame RFC 6455 or the dialect does not allow there, on which the client gave up; `null` when none. */
  readonly error: string | null
}

/** Whether the server itself ended the conversation. Any other end leaves later events unseen: the capture is cut. */
function endedByServer({ end, error }: ConversationState, closeFrameReceived: boolean): boolean {
  switch (end.kind) {
    case 'server_complete':
    case 'connection_error':
    case 'not_started':
      return true
    case 'server_error':
      return error === null
    case 'socket_closed':
      return closeFrameReceived
    case 'client_stop':
    case 'cut':
      return false
    default:
      return assertNever(end, 'GraphqlWsEnd')
  }
}

const notStarted = (
  why: Extract<GraphqlWsEnd, { readonly kind: 'not_started' }>['why'],
): ConversationState => ({
  end: { kind: 'not_started', why },
  acked: false,
  nextCount: 0,
  error: null,
})

/**
 * `connection_init` -> `connection_ack` -> `subscribe` -> `next`* -> `complete` over an accepted session.
 * The deadline is the broker wire deadline; on abort the session is closed and the end is a `duration_window` cut.
 */
async function converse(
  session: BrokerWsSession,
  plan: GraphqlWsSubscriptionPlan,
  deadline: AbortSignal,
  timeoutMs: number,
): Promise<ConversationState> {
  const { dialect } = plan
  let acked = false
  let nextCount = 0
  let error: string | null = null
  const endsAt = Date.now() + timeoutMs
  const send = async (frame: GraphqlWsClientFrame): Promise<CutEnd | null> => {
    const text = encodeGraphqlWsFrame(dialect, frame)
    if (text === null || !session.isOpen) return null
    const sent = await session.send(
      { opcode: 'text', data: Buffer.from(text) },
      { kind: 'until_close' },
    )
    switch (sent.kind) {
      case 'budget_exhausted':
        return BUDGET_CUTS[sent.exhausted]
      case 'sent':
      // The session ended first: the next read says by whom.
      case 'session_failed':
      case 'closed':
        return null
      default:
        return assertNever(sent, 'WsSendOutcome')
    }
  }
  // A null read is an expired wait on a still-open session or a closed session. Classify it by session state,
  // never by re-reading the wall clock: libuv timers start from the cached loop time, so under load the wait
  // expires before `Date.now()` reaches `endsAt` and a silent-but-open server would be misreported as closed.
  const stopped = (): GraphqlWsEnd =>
    deadline.aborted || session.isOpen ? DEADLINE_CUT : { kind: 'socket_closed' }
  const read = async (): Promise<ConversationRead> => {
    for (;;) {
      const remaining = endsAt - Date.now()
      if (deadline.aborted || remaining <= 0) return { kind: 'ended', end: DEADLINE_CUT }
      const got = await session.recv(remaining)
      if (got.kind === 'idle') return { kind: 'ended', end: stopped() }
      if (got.kind === 'budget_exhausted') return { kind: 'ended', end: BUDGET_CUTS[got.exhausted] }
      if (got.kind === 'session_failed') {
        const { failure } = got
        switch (failure.kind) {
          case 'byte_budget':
            return { kind: 'ended', end: BUDGET_CUTS.byte_budget_exhausted }
          case 'frame_protocol':
            error = failure.message
            return { kind: 'ended', end: { kind: 'server_error' } }
          default:
            return assertNever(failure, 'WsSessionFailure')
        }
      }
      const frame = decodeGraphqlWsFrame(dialect, got.message.text)
      if (frame.kind === 'ping') {
        const pongCut = await send({ kind: 'pong' })
        if (pongCut) return { kind: 'ended', end: pongCut }
        continue
      }
      if (frame.kind === 'keepalive') continue
      return { kind: 'frame', frame: frame.kind }
    }
  }
  const finish = (end: GraphqlWsEnd): ConversationState => ({ end, acked, nextCount, error })

  const initCut = await send({ kind: 'init', payload: plan.initPayload ?? null })
  if (initCut) return finish(initCut)
  const ack = await read()
  if (ack.kind === 'ended') return finish(ack.end)
  if (ack.frame === 'connection_error') return finish({ kind: 'connection_error' })
  if (ack.frame !== 'ack') return finish({ kind: 'not_started', why: 'ack_missing' })
  acked = true
  const id = '1'
  const subscribeCut = await send({ kind: 'subscribe', id, payload: subscribePayload(plan) })
  if (subscribeCut) return finish(subscribeCut)
  for (;;) {
    const got = await read()
    if (got.kind === 'ended') {
      if (got.end === DEADLINE_CUT) await send({ kind: 'complete', id })
      return finish(got.end)
    }
    if (got.frame === 'next') {
      nextCount += 1
      if (!plan.untilFirstNext) continue
      await send({ kind: 'complete', id })
      return finish({ kind: 'client_stop', after: 'first_next' })
    }
    if (got.frame === 'complete') {
      await send({ kind: 'terminate' })
      return finish({ kind: 'server_complete' })
    }
    if (got.frame === 'connection_error') return finish({ kind: 'connection_error' })
    if (got.frame !== 'error')
      error = `GraphQL-over-WebSocket server sent a frame ${dialect} does not allow here`
    return finish({ kind: 'server_error' })
  }
}

/**
 * `ws` Transport entry for a staged GraphQL-over-WS plan: open the live {@link BrokerWsSession} on the broker-pinned
 * address with the broker-assembled headers (persona credentials + Origin) and the broker's live hooks, run one
 * bounded conversation, tear down. Frames are returned pre-redaction (the broker `redaction-projection` stage
 * scrubs them).
 */
export async function runGraphqlWsExchange(
  url: URL,
  address: PublicAddress,
  options: WebsocketWireOptions,
  plan: GraphqlWsSubscriptionPlan,
  deadline: AbortSignal,
): Promise<WebsocketWireResult> {
  const subprotocol = graphqlWsSubprotocol(plan.dialect)
  const session = await BrokerWsSession.open(url, address, {
    session: {
      egress: options.egress,
      maxBufferedBytes: options.maxBytes,
      headers: options.headers,
      logicalHost: options.logicalHost,
      subprotocols: [subprotocol],
      rejectUnauthorized: options.rejectUnauthorized,
      timeoutMs: options.timeoutMs,
      signal: deadline,
    },
    maxLoggedFrames: options.maxFrames * 2,
    live: options.live,
  })
  const onAbort = (): void => session.close(1000, 'deadline')
  deadline.addEventListener('abort', onAbort, { once: true })
  const log = session.log
  try {
    const { verdict, status, headers, headerLines } = session.handshake
    // Read at return time: the server's close frame (e.g. `4401`/`4403` init rejection) lands mid-conversation; the
    // frame log's honest capture accounting rides every settle.
    const settle = (s: ConversationState): WebsocketWireResult => {
      const accounting = session.accounting()
      return {
        connected: verdict.kind === 'accepted',
        upgradeStatus: status || null,
        upgradeHeaders: headers,
        upgradeHeaderLines: headerLines,
        subprotocol: wsNegotiatedSubprotocolOf(verdict),
        frames: log.frames,
        closeFrameReceived: session.closeFrameReceived,
        closeCode: session.closeInfo.code,
        closeReason: session.closeInfo.reason,
        ...accounting,
        captureTruncated:
          accounting.captureTruncated || !endedByServer(s, session.closeFrameReceived),
        error: s.error ?? wsUpgradeErrorOf(verdict),
        graphqlWs: {
          dialect: plan.dialect,
          end: s.end,
          acked: s.acked,
          nextCount: s.nextCount,
          truncatedFrames: accounting.truncatedFrames,
          truncatedBytes: accounting.truncatedBytes,
        },
      }
    }
    if (verdict.kind !== 'accepted') return settle(notStarted('upgrade_rejected'))
    if (verdict.subprotocol !== subprotocol) return settle(notStarted('subprotocol_rejected'))
    if (deadline.aborted)
      return settle({ end: DEADLINE_CUT, acked: false, nextCount: 0, error: null })
    return settle(await converse(session, plan, deadline, options.timeoutMs))
  } finally {
    deadline.removeEventListener('abort', onAbort)
    session.close()
  }
}
