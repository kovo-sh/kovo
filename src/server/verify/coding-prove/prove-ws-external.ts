/**
 * `CodingProveHost` adapters (`layer: verify`, rank 5):
 *   - host-brokered WebSocket (`kovo.ws`, RPC `ws`) riding the single brokered `probeWebsocket` path
 *     (`boundary/transport/ws-broker.ts`): the host plans only scope and the attested `Origin` (same-origin, or a
 *     round-minted `corsCanaryOrigin` the broker verifies); the script
 *     composes every frame (including any GraphQL-over-WS conversation) itself, and the injected broker port
 *     injects persona auth and redacts;
 *   - the external-HTTP fail-closed pre-gate over recorded traversal witnesses (`boundary/external`): it can add
 *     rejections, never confirmations.
 *
 * The verdict still comes exclusively from the untouched confirmation kernel.
 */
import type {
  BrokerWebsocketRequest,
  BrokerWebsocketResult,
  WsOriginAttestation,
  WsOutboundMessage,
} from '../../boundary/transport/broker-ws.ts'
import {
  graphqlWsAdmissionFrames,
  graphqlWsSubprotocol,
  type GraphqlWsConversationSummary,
  type GraphqlWsDialect,
  type GraphqlWsSubscriptionPlan,
} from '../../boundary/transport/ws-broker.ts'
import { err, type Err, isErr, ok, type Result } from '../../core/fx/result.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import { uncoveredNote } from '../../core/scope/uncovered-origins.ts'
import type {
  RuntimeForkDial,
  RuntimeRoundCaller,
} from '../../core/ports/kovo-scan-runtime-http.ts'
import { asJsonText, jsonTextOf, type JsonText } from './prove-handle-subst.ts'
import { isStrictBase64 } from './prove-http-body.ts'
import type { ProveHopQuiesce } from './prove-round-quiesce.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'

/** Brokered WebSocket port (`RequestBroker.probeWebsocket` bound to the run grant + signal). */
export type CodingProveWsSend = (
  persona: string | null,
  req: BrokerWebsocketRequest,
  /** The conversation's round admission (`roundHopQuiesceOf`, shared with `kovo.http` / `kovo.browser`). */
  quiesce: ProveHopQuiesce,
  /** The round's host-minted exchange id: the transport records the conversation's one run fact under it. */
  exchangeId: string,
  /** The round's session key (`RoundState.session`): its messages share the round's one egress judge. */
  round: string,
  /** The lab fork the conversation dials (`null`: the live target); its URL and headers stay canonical either way. */
  forkDial: RuntimeForkDial | null,
  /** Who runs the round: the conversation rides the session jar of that worker's assignment, like its HTTP hops. */
  caller: RuntimeRoundCaller,
) => Promise<BrokerWebsocketResult>

/** Script / RPC facing WebSocket request (`kovo.ws(...)`, RPC `ws`). */
export interface CodingProveWsInput {
  readonly url: string
  readonly persona?: string
  /** Subprotocol offered on the upgrade (`Sec-WebSocket-Protocol`), e.g. `graphql-transport-ws`. */
  readonly protocol?: string
  /** First frame (text / JSON value), e.g. a script-composed `connection_init`. */
  readonly initMessage?: unknown
  /** Second frame (text / JSON value), e.g. a script-composed GraphQL `subscribe` / `start` message. */
  readonly subscribeMessage?: unknown
  /**
   * Extra ordered frames sent after `initMessage` / `subscribeMessage` (multi-frame flows). A frame given as exactly
   * `{ binaryBase64 }` is sent as one binary (opcode `0x2`) frame carrying the decoded bytes verbatim.
   */
  readonly messages?: readonly unknown[]
  /** Connect query parameters appended (URL-encoded, mint handles resolved) to the same-origin upgrade URL. */
  readonly query?: Readonly<Record<string, string>>
  /** Upgrade request headers (scope, `Origin` and persona auth stay host-owned). */
  readonly headers?: NonNullable<HeaderBag>
  /**
   * Cross-site upgrade `Origin`: admitted ONLY as a round-minted `corsCanaryOrigin` (or the target origin itself);
   * any other origin fails closed before anything is sent. Omitted = the target origin.
   */
  readonly origin?: string
  /** Host-owned settlement tag (the host's `anon` replay); a script slots a conversation with `kovo.bind`. */
  readonly role?: string
  /**
   * Stop the GraphQL-over-WS subscription after its first delivered `next` (broker sends the client `complete`).
   * Needs one script-composed `subscribeMessage` frame; `protocol` (a GraphQL-over-WS subprotocol) defaults to
   * `graphql-transport-ws` when omitted.
   */
  readonly untilFirstNext?: boolean
  readonly timeoutMs?: number
}

export interface CodingProveWsOutcome {
  readonly connected: boolean
  readonly upgradeStatus: number | null
  readonly subprotocol: string | null
  /** `opcode: 'binary'` frames carry their bytes base64-encoded in `data`. */
  readonly frames: readonly {
    readonly direction: 'sent' | 'received'
    readonly opcode: 'text' | 'binary'
    readonly data: string
  }[]
  readonly closeCode: number | null
  readonly error: string | null
  readonly graphqlWs: GraphqlWsConversationSummary | null
  /** The broker cut the capture (frames / bytes left out are counted, never silently dropped). */
  readonly captureTruncated: boolean
  readonly truncatedFrames: number
  readonly truncatedBytes: number
  /** Who chose the upgrade `Origin` (same-origin or a host-minted cross-site canary). */
  readonly originAttestation: WsOriginAttestation | null
  /** The round exchange recording this conversation (`kovo.bind({ probe: conv })` slots it). */
  readonly exchangeId: string
}

/** Why a `kovo.ws` request never left the host: malformed, out of scope, or no broker to send it. */
export interface WsRequestRefusal {
  readonly kind: 'invalid_request' | 'off_scope' | 'unminted_origin' | 'unavailable'
  readonly message: string
}

/** A {@link WsRequestRefusal} as a script's `kovo.ws` rejects with it: read only where a script let it escape. */
export class ProveWsRequestError extends Error {
  readonly code: WsRequestRefusal['kind']
  constructor(code: ProveWsRequestError['code'], message: string) {
    super(message)
    this.name = 'ProveWsRequestError'
    this.code = code
  }
}

const KOVO_WS_FIELDS =
  'url, query?: Record<string, string>, protocol?, headers?, origin?, initMessage?, subscribeMessage?, ' +
  'messages?: (unknown | { binaryBase64 })[], untilFirstNext?, timeoutMs?'
export const KOVO_WS_USAGE =
  `kovo.ws(persona, url, { ${KOVO_WS_FIELDS.slice('url, '.length)} }?) | kovo.ws(persona, { ${KOVO_WS_FIELDS} }) | ` +
  `kovo.ws({ persona?, ${KOVO_WS_FIELDS} })`

function isPlainRecord(val: unknown): val is Record<string, unknown> {
  return val !== null && typeof val === 'object' && !Array.isArray(val)
}

/** Every key a `kovo.ws` request object may carry; anything else is a misuse (never silently dropped). */
const KOVO_WS_KEYS: Readonly<Record<string, true>> = {
  url: true,
  persona: true,
  protocol: true,
  initMessage: true,
  subscribeMessage: true,
  messages: true,
  query: true,
  headers: true,
  origin: true,
  untilFirstNext: true,
  timeoutMs: true,
}

/** Call-shape misuse: `sandbox_api_misuse` with the exact usage signature, same class as `kovo.http`. */
function wsMisuse(problem: string): ProveSandboxApiMisuseError {
  return new ProveSandboxApiMisuseError(`kovo.ws: ${problem}`, KOVO_WS_USAGE)
}

/**
 * Accept `kovo.ws(persona, url, opts?)`, `kovo.ws(persona, req)` and `kovo.ws({ persona?, url, ... })` (the same
 * three forms as `kovo.http`), returning one validated request. Misuse fails closed with the exact usage signature
 * before anything is planned or sent.
 */
export function normalizeProveWsCall(...args: unknown[]): CodingProveWsInput {
  // Trailing `undefined`s are absent arguments; anything past `(persona, url, opts)` is never silently dropped.
  while (args.length > 1 && args.at(-1) === undefined) args = args.slice(0, -1)
  if (args.length > 3) throw wsMisuse(`expected at most 3 arguments, got ${args.length}`)
  const [first, second, third] = args
  let raw: Record<string, unknown>
  if (args.length === 3) {
    if (typeof first !== 'string' || typeof second !== 'string' || !isPlainRecord(third)) {
      throw wsMisuse('3 arguments must be (persona, url, options object)')
    }
    for (const key of ['persona', 'url'] as const) {
      if (third[key] !== undefined && third[key] !== (key === 'url' ? second : first)) {
        throw wsMisuse(`${key} given twice with different values`)
      }
    }
    raw = { ...third, url: second, persona: first }
  } else if (typeof first === 'string') {
    if (typeof second === 'string') raw = { url: second, persona: first }
    else if (isPlainRecord(second)) {
      if (second['persona'] !== undefined && second['persona'] !== first) {
        throw wsMisuse('persona given twice with different values')
      }
      raw = { ...second, persona: first }
    } else throw wsMisuse('second argument must be a url string or a request object')
  } else if (isPlainRecord(first) && second === undefined) {
    raw = first
  } else {
    throw wsMisuse('expected (persona, req) or a single request object')
  }
  if (Object.hasOwn(raw, 'role'))
    throw wsMisuse(
      "no role option: open the conversation inside kovo.probe(fn) or kovo.control('<slot>', fn)",
    )
  const unknownKeys = Object.keys(raw).filter(k => !Object.hasOwn(KOVO_WS_KEYS, k))
  if (unknownKeys.length > 0) throw wsMisuse(`unknown option key(s): ${unknownKeys.join(', ')}`)
  if (typeof raw['url'] !== 'string' || raw['url'].trim().length === 0) {
    throw wsMisuse('url must be a non-empty string')
  }
  const timeoutMs = raw['timeoutMs']
  if (
    timeoutMs !== undefined &&
    !(typeof timeoutMs === 'number' && Number.isFinite(timeoutMs) && timeoutMs > 0)
  ) {
    throw wsMisuse('"timeoutMs" must be a positive finite number')
  }
  for (const key of ['persona', 'protocol', 'origin'] as const) {
    if (raw[key] !== undefined && typeof raw[key] !== 'string')
      throw wsMisuse(`"${key}" must be a string`)
  }
  if (raw['untilFirstNext'] !== undefined && typeof raw['untilFirstNext'] !== 'boolean') {
    throw wsMisuse('"untilFirstNext" must be a boolean')
  }
  if (raw['messages'] !== undefined && !Array.isArray(raw['messages'])) {
    throw wsMisuse('"messages" must be an array of frames')
  }
  const rawHeaders = raw['headers']
  if (rawHeaders !== undefined && !isPlainRecord(rawHeaders))
    throw wsMisuse('"headers" must be a plain object')
  const query = queryOf(raw['query'])
  const extra: readonly unknown[] = Array.isArray(raw['messages']) ? raw['messages'] : []
  for (const frame of [raw['initMessage'], raw['subscribeMessage'], ...extra]) binaryFrameOf(frame)
  const headers = rawHeaders
    ? Object.freeze(Object.fromEntries(Object.entries(rawHeaders).map(([k, v]) => [k, String(v)])))
    : undefined
  const str = (key: 'persona' | 'protocol' | 'origin') =>
    typeof raw[key] === 'string' ? { [key]: raw[key] } : {}
  return Object.freeze({
    url: raw['url'],
    ...str('persona'),
    ...str('protocol'),
    ...str('origin'),
    ...(raw['initMessage'] !== undefined ? { initMessage: raw['initMessage'] } : {}),
    ...(raw['subscribeMessage'] !== undefined ? { subscribeMessage: raw['subscribeMessage'] } : {}),
    ...(typeof raw['untilFirstNext'] === 'boolean'
      ? { untilFirstNext: raw['untilFirstNext'] }
      : {}),
    ...(typeof raw['timeoutMs'] === 'number' ? { timeoutMs: raw['timeoutMs'] } : {}),
    ...(headers !== undefined ? { headers } : {}),
    ...(query !== undefined ? { query } : {}),
    ...(Array.isArray(raw['messages']) ? { messages: Object.freeze([...raw['messages']]) } : {}),
  })
}

/** `query` must be a plain object of string values (an array / nested value is never silently stringified). */
function queryOf(raw: unknown): Readonly<Record<string, string>> | undefined {
  if (raw === undefined) return undefined
  if (!isPlainRecord(raw)) throw wsMisuse('"query" must be a plain object of string values')
  const bad = Object.entries(raw).filter(([, v]) => typeof v !== 'string')
  if (bad.length > 0)
    throw wsMisuse(`"query" values must be strings (${bad.map(([k]) => k).join(', ')})`)
  return Object.freeze({ ...(raw as Record<string, string>) })
}

/**
 * A frame given as exactly `{ binaryBase64: string }` is one binary frame; any other value is a text frame. Malformed
 * base64 (or a `binaryBase64` key beside other keys) fails closed instead of being sent as JSON text.
 */
function binaryFrameOf(value: unknown): { readonly binaryBase64: string } | null {
  if (!isPlainRecord(value) || !Object.hasOwn(value, 'binaryBase64')) return null
  const b64 = value['binaryBase64']
  if (Object.keys(value).length !== 1 || typeof b64 !== 'string' || !isStrictBase64(b64)) {
    throw wsMisuse(
      'a binary frame must be exactly { binaryBase64: <standard padded base64 string> }',
    )
  }
  return { binaryBase64: b64 }
}

/** Mint-handle substitution by carrier: a plaintext spliced into serialized JSON is always JSON-escaped. */
export interface WsHandleResolver {
  readonly text: (plain: string) => string
  readonly jsonText: (serialized: JsonText) => JsonText
}

/** Text frames resolve mint handles (escaped when the frame is JSON); binary frame bytes are sent verbatim. */
function outboundMessageOf(value: unknown, resolver: WsHandleResolver): WsOutboundMessage {
  const binary = binaryFrameOf(value)
  if (binary !== null) return binary
  if (typeof value !== 'string') return resolver.jsonText(jsonTextOf(value))
  const json = asJsonText(value)
  return json === null ? resolver.text(value) : resolver.jsonText(json)
}

/** A plain JSON object with its mint handles resolved. */
const resolvedRecordOf = (
  value: Readonly<Record<string, unknown>>,
  resolver: WsHandleResolver,
): Record<string, unknown> =>
  JSON.parse(resolver.jsonText(jsonTextOf(value))) as Record<string, unknown>

const GRAPHQL_WS_DIALECTS: readonly GraphqlWsDialect[] = [
  'graphql-ws',
  'subscriptions-transport-ws',
]

function wsInvalid(message: string): Err<WsRequestRefusal> {
  return err({ kind: 'invalid_request', message: `kovo.ws: ${message}` })
}

/** The dialect an `untilFirstNext` call without an explicit `protocol` speaks (`graphql-transport-ws` on the wire). */
const UNTIL_FIRST_NEXT_DEFAULT_DIALECT: GraphqlWsDialect = 'graphql-ws'

/** The subscribe payload fields the broker conversation (`GraphqlWsSubscriptionPlan`) carries. */
interface SubscribePayload {
  readonly query: string
  readonly variables?: Readonly<Record<string, unknown>>
  readonly operationName?: string
}
type SubscribePayloadKey = 'query' | 'variables' | 'operationName'
const SUBSCRIBE_PAYLOAD_KEYS: Record<SubscribePayloadKey, true> = {
  query: true,
  variables: true,
  operationName: true,
} satisfies Readonly<Record<keyof SubscribePayload, true>>

/** The script's subscribe payload; a field the broker conversation cannot carry fails closed, never dropped. */
function subscribePayloadOf(payload: unknown): Result<SubscribePayload, WsRequestRefusal> {
  if (!isPlainRecord(payload) || typeof payload['query'] !== 'string') {
    return wsInvalid(
      'untilFirstNext needs subscribeMessage = a subscribe frame { type, id, payload: { query } }',
    )
  }
  const { query, variables, operationName } = payload
  const unknownKeys = Object.keys(payload).filter(k => !Object.hasOwn(SUBSCRIBE_PAYLOAD_KEYS, k))
  if (unknownKeys.length > 0) {
    return wsInvalid(
      `untilFirstNext cannot carry subscribeMessage.payload key(s): ${unknownKeys.join(', ')} (it sends only ` +
        `${Object.keys(SUBSCRIBE_PAYLOAD_KEYS).join(', ')}); omit untilFirstNext to send the frame as written`,
    )
  }
  if (variables !== undefined && !isPlainRecord(variables)) {
    return wsInvalid('subscribeMessage.payload.variables must be a plain object')
  }
  if (operationName !== undefined && typeof operationName !== 'string') {
    return wsInvalid('subscribeMessage.payload.operationName must be a string')
  }
  return ok({
    query,
    ...(variables !== undefined ? { variables } : {}),
    ...(operationName !== undefined ? { operationName } : {}),
  })
}

/**
 * `untilFirstNext: true` -> the broker GraphQL-over-WS conversation (`graphqlSubscription`), which alone can stop
 * after the first `next`. The dialect is the one whose wire subprotocol equals the script's `protocol`; an omitted /
 * blank `protocol` defaults to `graphql-transport-ws` (an explicit one is authoritative). The message body is lifted from
 * the script's own subscribe frame, whose `type` must be the dialect's subscribe type. A script `initMessage`
 * (`connection_init`) rides as the init message body; `messages[]` fail closed.
 */
function untilFirstNextPlanOf(
  input: CodingProveWsInput,
  resolver: WsHandleResolver,
): Result<GraphqlWsSubscriptionPlan, WsRequestRefusal> {
  const explicit = typeof input.protocol === 'string' ? input.protocol.trim() : ''
  const protocol = explicit || graphqlWsSubprotocol(UNTIL_FIRST_NEXT_DEFAULT_DIALECT)
  const dialect = GRAPHQL_WS_DIALECTS.find(d => graphqlWsSubprotocol(d) === protocol)
  if (dialect === undefined) {
    const offered = GRAPHQL_WS_DIALECTS.map(graphqlWsSubprotocol).join(' | ')
    return wsInvalid(`untilFirstNext needs protocol = a GraphQL-over-WS subprotocol (${offered})`)
  }
  if ((input.messages?.length ?? 0) > 0) {
    return wsInvalid('untilFirstNext runs the broker conversation; messages[] cannot ride it')
  }
  const init = initPayloadOf(input.initMessage, resolver)
  if (isErr(init)) return init
  const initPayload = init.value
  const frame = scriptFrameOf(input.subscribeMessage)
  const { type, payload } = isPlainRecord(frame) ? frame : {}
  const subscribe = subscribePayloadOf(payload)
  if (isErr(subscribe)) return subscribe
  const { query: rawQuery, variables, operationName } = subscribe.value
  const query = resolver.text(rawQuery)
  const expected = JSON.parse(graphqlWsAdmissionFrames({ dialect, query })[1]!) as { type: string }
  if (type !== expected.type) {
    return wsInvalid(`subscribeMessage.type must be "${expected.type}" for subprotocol ${protocol}`)
  }
  return ok({
    dialect,
    query,
    ...(variables !== undefined ? { variables: resolvedRecordOf(variables, resolver) } : {}),
    ...(operationName !== undefined ? { operationName } : {}),
    ...(initPayload !== null ? { initPayload } : {}),
    untilFirstNext: true,
  })
}

/** A script frame given as an object or JSON text; unparseable text is `null` (the caller fails closed). */
function scriptFrameOf(raw: unknown): unknown {
  if (typeof raw !== 'string') return raw
  try {
    return JSON.parse(raw) as unknown
  } catch {
    return null
  }
}

/**
 * The conversation's `connection_init` message body, lifted from the script's own `initMessage`
 * (`{ type: 'connection_init', payload?: {...} }`, mint handles resolved); `null` when absent or body-less.
 */
function initPayloadOf(
  raw: unknown,
  resolver: WsHandleResolver,
): Result<Record<string, unknown> | null, WsRequestRefusal> {
  if (raw === undefined) return ok(null)
  const frame = scriptFrameOf(raw)
  if (!isPlainRecord(frame) || frame['type'] !== 'connection_init') {
    return wsInvalid(
      'untilFirstNext needs initMessage = a { type: "connection_init", payload? } frame',
    )
  }
  const payload = frame['payload']
  if (payload === undefined || payload === null) return ok(null)
  if (!isPlainRecord(payload)) return wsInvalid('initMessage.payload must be a plain object')
  return ok(resolvedRecordOf(payload, resolver))
}

/** Caller upgrade headers with mint handles resolved; the broker still enforces its forbidden-caller-header policy. */
function headersOf(
  raw: CodingProveWsInput['headers'],
  resolver: WsHandleResolver,
): { readonly headers: Record<string, string> } | null {
  if (raw === undefined) return null
  if (!isPlainRecord(raw)) throw wsMisuse('"headers" must be a plain object')
  const entries = Object.entries(raw)
  if (entries.length === 0) return null
  return { headers: Object.fromEntries(entries.map(([k, v]) => [k, resolver.text(String(v))])) }
}

/**
 * The attested upgrade `Origin`: the target origin itself (default), or exactly one of the round's host-minted
 * canary origins (`corsCanaryOrigin` mints). An arbitrary, unminted third-party origin fails closed.
 */
function originAttestationOf(
  requested: string | undefined,
  targetOrigin: string,
  canaryOrigins: ReadonlySet<string>,
): Result<
  { readonly originHeader: string; readonly attestation: WsOriginAttestation },
  WsRequestRefusal
> {
  if (requested === undefined || requested === targetOrigin) {
    return ok({ originHeader: targetOrigin, attestation: { kind: 'same_origin' } })
  }
  if (!canaryOrigins.has(requested)) {
    return err({
      kind: 'unminted_origin',
      message:
        'kovo.ws: "origin" must be the target origin or a host-minted canary origin (kovo.mint("corsCanaryOrigin"))',
    })
  }
  return ok({
    originHeader: requested,
    attestation: { kind: 'host_minted_cross_site', canaryOrigin: requested },
  })
}

/** Where one `kovo.ws` conversation may go and which cross-site `Origin` values it may carry. */
export interface WsPlanScope {
  readonly targetOrigin: string
  readonly allowedOrigins: ReadonlySet<string>
  /** `ProveHostCore.uncoveredOrigins`: only the text of a refusal reads them. */
  readonly uncoveredOrigins: ReadonlySet<string>
  /** The round's host-minted canary origins: the only cross-site `Origin` values `kovo.ws` may send. */
  readonly canaryOrigins: ReadonlySet<string>
}

/**
 * A round's `kovo.ws` plan scope: the host scope plus the origins the round minted as `corsCanaryOrigin`
 * (self-substituting mints: plaintext === minted origin; exact origin equality only).
 */
export function wsPlanScope(
  core: Omit<WsPlanScope, 'canaryOrigins'>,
  mints: Iterable<{ readonly kind: string; readonly plaintext: string }>,
): WsPlanScope {
  const canaryOrigins = new Set<string>()
  for (const m of mints) {
    if (m.kind === 'corsCanaryOrigin' && URL.parse(m.plaintext)?.origin === m.plaintext) {
      canaryOrigins.add(m.plaintext)
    }
  }
  const { targetOrigin, allowedOrigins, uncoveredOrigins } = core
  return { targetOrigin, allowedOrigins, uncoveredOrigins, canaryOrigins }
}

/**
 * Plan one brokered WebSocket request: resolve against the target origin, map `ws(s):` onto the HTTP
 * scope origin, refuse anything outside `allowedOrigins`, and pin the attested `Origin` header (same-origin, or a
 * round-minted canary origin listed in `canaryOrigins`).
 * `resolver` substitutes host mint handles into the outbound pieces, by carrier ({@link WsHandleResolver}). The request is first
 * validated through `normalizeProveWsCall` (the one `kovo.ws` call-shape path).
 */
export function planProveWebsocket(
  call: CodingProveWsInput,
  scope: WsPlanScope,
  resolver: WsHandleResolver,
): Result<BrokerWebsocketRequest, WsRequestRefusal> {
  // The host-owned `role` tag (the anon replay's) is recorded with the exchange, never part of the call shape.
  const { role: _hostTag, ...shape } = call
  const input = normalizeProveWsCall(shape)
  const url = new URL(resolver.text(input.url), scope.targetOrigin)
  for (const [key, value] of Object.entries(input.query ?? {})) {
    url.searchParams.append(key, resolver.text(value))
  }
  if (url.protocol === 'ws:') url.protocol = 'http:'
  else if (url.protocol === 'wss:') url.protocol = 'https:'
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    return wsInvalid(`unsupported scheme "${url.protocol}"`)
  }
  if (!scope.allowedOrigins.has(url.origin)) {
    const note = uncoveredNote(url.origin, scope.uncoveredOrigins)
    return err({
      kind: 'off_scope',
      message: `origin "${url.origin}" is outside allowedOrigins${note}`,
    })
  }
  const persona = typeof input.persona === 'string' ? input.persona.trim() : ''
  const origin = originAttestationOf(input.origin, url.origin, scope.canaryOrigins)
  if (isErr(origin)) return origin
  const { originHeader, attestation } = origin.value
  const base: BrokerWebsocketRequest = {
    origin: url.origin,
    pathAndQuery: `${url.pathname}${url.search}`,
    originHeader,
    originAttestation: attestation,
    ...(headersOf(input.headers, resolver) ?? {}),
    ...(persona && persona !== 'anonymous' ? { persona } : {}),
    ...(typeof input.timeoutMs === 'number' &&
    Number.isFinite(input.timeoutMs) &&
    input.timeoutMs > 0
      ? { timeoutMs: Math.floor(input.timeoutMs) }
      : {}),
  }
  if (input.untilFirstNext === true) {
    const plan = untilFirstNextPlanOf(input, resolver)
    return isErr(plan) ? plan : ok({ ...base, graphqlSubscription: plan.value })
  }
  const sendMessages = [input.initMessage, input.subscribeMessage, ...(input.messages ?? [])]
    .filter(m => m !== undefined)
    .map(m => outboundMessageOf(m, resolver))
  return ok({
    ...base,
    ...(typeof input.protocol === 'string' && input.protocol.trim().length > 0
      ? { subprotocols: [input.protocol.trim()] }
      : {}),
    ...(sendMessages.length > 0 ? { sendMessages } : {}),
  })
}

/** Project a broker result into the script-facing outcome (its round `exchangeId`), scrubbing every string. */
export function projectProveWebsocket(
  res: BrokerWebsocketResult,
  scrub: (text: string) => string,
  exchangeId: string,
): CodingProveWsOutcome {
  return Object.freeze({
    connected: res.connected,
    upgradeStatus: res.upgradeStatus,
    subprotocol: res.subprotocol,
    frames: Object.freeze(
      res.frames.map(f =>
        Object.freeze({ direction: f.direction, opcode: f.opcode, data: scrub(f.data) }),
      ),
    ),
    closeCode: res.closeCode,
    error: res.error === null ? null : scrub(res.error),
    graphqlWs: res.graphqlWs,
    captureTruncated: res.captureTruncated,
    truncatedFrames: res.truncatedFrames,
    truncatedBytes: res.truncatedBytes,
    originAttestation: res.originAttestation,
    exchangeId,
  })
}
