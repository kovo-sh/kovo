/**
 * `CodingProveHost` adapters (`layer: verify`, rank 5) for two already-landed boundary capabilities:
 *   - host-brokered WebSocket / GraphQL-over-WS (`kovo.ws`, RPC `ws`) riding the single brokered
 *     `probeWebsocket` path (`boundary/transport/ws-broker.ts`): the host plans the request (scope,
 *     same-origin `Origin`, dialect plan), the injected broker port injects persona auth and redacts;
 *   - external-HTTP verification (`boundary/external`): the in-band static-traversal differential with a
 *     clean twin, riding the host's brokered HTTP exchange.
 *
 * The traversal adapter is a fail-closed pre-gate only: it can add rejections, never confirmations.
 * The verdict still comes exclusively from the untouched confirmation kernel.
 */
import type {
  BrokerWebsocketRequest,
  BrokerWebsocketResult,
} from '../../boundary/transport/broker-ws.ts'
import {
  isGraphqlWsDialect,
  type GraphqlWsConversationSummary,
  type GraphqlWsSubscriptionPlan,
} from '../../boundary/transport/ws-broker.ts'
import {
  buildExternalStaticTraversalWitness,
  runExternalStaticTraversalProbe,
  type ExternalStaticTraversalWitness,
  type ExternalTraversalFetch,
  type ExternalTraversalIndicator,
} from '../../boundary/external/index.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'

/** Brokered WebSocket port (`RequestBroker.probeWebsocket` bound to the run grant + signal). */
export type CodingProveWsSend = (
  persona: string | null,
  req: BrokerWebsocketRequest,
) => Promise<BrokerWebsocketResult>

/** Script / RPC facing WebSocket request (`kovo.ws(...)`, RPC `ws`). */
export interface CodingProveWsInput {
  readonly url: string
  readonly persona?: string
  /** GraphQL-over-WS dialect (`graphql-ws` / `subscriptions-transport-ws`) or a raw subprotocol. */
  readonly protocol?: string
  /** Raw-protocol first frame; rejected for GraphQL dialects (`connection_init` is host-owned). */
  readonly initMessage?: unknown
  /** GraphQL: query string or `{ query, variables?, operationName? }`; raw: frame text / JSON value. */
  readonly subscribeMessage?: unknown
  /** Raw protocol only: extra ordered frames sent after `initMessage` / `subscribeMessage` (multi-frame flows). */
  readonly messages?: readonly unknown[]
  /** Upgrade request headers (scope, `Origin` and persona auth stay host-owned). */
  readonly headers?: Readonly<Record<string, string>>
  /** Script-declared differential role label (`anon` / `control` / `probe`), recorded with the exchange. */
  readonly role?: string
  readonly untilFirstNext?: boolean
  readonly timeoutMs?: number
}

export interface CodingProveWsOutcome {
  readonly connected: boolean
  readonly upgradeStatus: number | null
  readonly subprotocol: string | null
  readonly frames: readonly { readonly direction: 'sent' | 'received'; readonly data: string }[]
  readonly closeCode: number | null
  readonly error: string | null
  readonly graphqlWs: GraphqlWsConversationSummary | null
}

/** Thrown when a `kovo.ws` request is malformed or out of scope (fail-closed, never sent). */
export class ProveWsRequestError extends Error {
  readonly code: 'invalid_request' | 'off_scope' | 'unavailable'
  constructor(code: ProveWsRequestError['code'], message: string) {
    super(message)
    this.name = 'ProveWsRequestError'
    this.code = code
  }
}

const KOVO_WS_FIELDS =
  'url, protocol?, headers?, initMessage?, subscribeMessage?, messages?: unknown[], role?, untilFirstNext?, timeoutMs?'
export const KOVO_WS_USAGE = `kovo.ws(persona, url | { ${KOVO_WS_FIELDS} }) or kovo.ws({ persona?, ${KOVO_WS_FIELDS} })`

function isPlainRecord(val: unknown): val is Record<string, unknown> {
  return val !== null && typeof val === 'object' && !Array.isArray(val)
}

/** Every key a `kovo.ws` request object may carry; anything else is a misuse (never silently dropped). */
const KOVO_WS_KEYS: ReadonlySet<string> = new Set([
  'url',
  'persona',
  'protocol',
  'initMessage',
  'subscribeMessage',
  'messages',
  'headers',
  'role',
  'untilFirstNext',
  'timeoutMs',
])

/** Call-shape misuse: `sandbox_api_misuse` with the exact usage signature, same class as `kovo.http`. */
function wsMisuse(problem: string): ProveSandboxApiMisuseError {
  return new ProveSandboxApiMisuseError(`kovo.ws: ${problem}`, KOVO_WS_USAGE)
}

/**
 * Accept `kovo.ws(persona, urlOrReq)` and `kovo.ws({ persona?, url, ... })` (symmetric with `kovo.http`), returning
 * one validated request. Misuse fails closed with the exact usage signature before anything is planned or sent.
 */
export function normalizeProveWsCall(...args: unknown[]): CodingProveWsInput {
  // Trailing `undefined`s are absent arguments; anything past `(persona, req)` is never silently dropped.
  while (args.length > 1 && args.at(-1) === undefined) args = args.slice(0, -1)
  if (args.length > 2) throw wsMisuse(`expected at most 2 arguments, got ${args.length}`)
  const [first, second] = args
  let raw: Record<string, unknown>
  if (typeof first === 'string') {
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
  const unknownKeys = Object.keys(raw).filter(k => !KOVO_WS_KEYS.has(k))
  if (unknownKeys.length > 0) throw wsMisuse(`unknown option key(s): ${unknownKeys.join(', ')}`)
  if (typeof raw['url'] !== 'string' || raw['url'].trim().length === 0) {
    throw wsMisuse('url must be a non-empty string')
  }
  if (raw['untilFirstNext'] !== undefined && typeof raw['untilFirstNext'] !== 'boolean') {
    throw wsMisuse('"untilFirstNext" must be a boolean')
  }
  const timeoutMs = raw['timeoutMs']
  if (
    timeoutMs !== undefined &&
    !(typeof timeoutMs === 'number' && Number.isFinite(timeoutMs) && timeoutMs > 0)
  ) {
    throw wsMisuse('"timeoutMs" must be a positive finite number')
  }
  for (const key of ['persona', 'protocol', 'role'] as const) {
    if (raw[key] !== undefined && typeof raw[key] !== 'string')
      throw wsMisuse(`"${key}" must be a string`)
  }
  if (raw['messages'] !== undefined && !Array.isArray(raw['messages'])) {
    throw wsMisuse('"messages" must be an array of frames')
  }
  const rawHeaders = raw['headers']
  if (rawHeaders !== undefined && !isPlainRecord(rawHeaders))
    throw wsMisuse('"headers" must be a plain object')
  const headers = rawHeaders
    ? Object.freeze(Object.fromEntries(Object.entries(rawHeaders).map(([k, v]) => [k, String(v)])))
    : undefined
  const str = (key: 'persona' | 'protocol' | 'role') =>
    typeof raw[key] === 'string' ? { [key]: raw[key] } : {}
  return Object.freeze({
    url: raw['url'],
    ...str('persona'),
    ...str('protocol'),
    ...str('role'),
    ...(raw['initMessage'] !== undefined ? { initMessage: raw['initMessage'] } : {}),
    ...(raw['subscribeMessage'] !== undefined ? { subscribeMessage: raw['subscribeMessage'] } : {}),
    ...(typeof raw['untilFirstNext'] === 'boolean'
      ? { untilFirstNext: raw['untilFirstNext'] }
      : {}),
    ...(typeof raw['timeoutMs'] === 'number' ? { timeoutMs: raw['timeoutMs'] } : {}),
    ...(headers !== undefined ? { headers } : {}),
    ...(Array.isArray(raw['messages']) ? { messages: Object.freeze([...raw['messages']]) } : {}),
  })
}

function frameText(value: unknown): string {
  return typeof value === 'string' ? value : JSON.stringify(value)
}

function graphqlPlanOf(
  dialect: GraphqlWsSubscriptionPlan['dialect'],
  input: CodingProveWsInput,
  resolve: (text: string) => string,
): GraphqlWsSubscriptionPlan {
  if (input.initMessage !== undefined) {
    throw new ProveWsRequestError(
      'invalid_request',
      'kovo.ws: initMessage is host-owned for GraphQL dialects (persona auth rides the upgrade headers)',
    )
  }
  if (input.messages !== undefined && input.messages.length > 0) {
    throw new ProveWsRequestError(
      'invalid_request',
      'kovo.ws: messages[] is raw-protocol only (GraphQL dialect frames are host-owned)',
    )
  }
  const sub = input.subscribeMessage
  const rec = sub !== null && typeof sub === 'object' ? (sub as Record<string, unknown>) : null
  const query =
    typeof sub === 'string' ? sub : rec && typeof rec.query === 'string' ? rec.query : ''
  if (query.trim().length === 0) {
    throw new ProveWsRequestError(
      'invalid_request',
      'kovo.ws: GraphQL subscribeMessage needs a query',
    )
  }
  const variables =
    rec &&
    rec.variables !== null &&
    typeof rec.variables === 'object' &&
    !Array.isArray(rec.variables)
      ? (JSON.parse(resolve(JSON.stringify(rec.variables))) as Record<string, unknown>)
      : undefined
  return {
    dialect,
    query: resolve(query),
    ...(variables !== undefined ? { variables } : {}),
    ...(rec && typeof rec.operationName === 'string' ? { operationName: rec.operationName } : {}),
    ...(input.untilFirstNext === true ? { untilFirstNext: true } : {}),
  }
}

/** Caller upgrade headers with mint handles resolved; the broker still enforces its forbidden-caller-header policy. */
function headersOf(
  raw: CodingProveWsInput['headers'],
  resolve: (text: string) => string,
): { readonly headers: Record<string, string> } | null {
  if (raw === undefined) return null
  if (!isPlainRecord(raw)) throw wsMisuse('"headers" must be a plain object')
  const entries = Object.entries(raw)
  if (entries.length === 0) return null
  return { headers: Object.fromEntries(entries.map(([k, v]) => [k, resolve(String(v))])) }
}

/**
 * Plan one brokered WebSocket request: resolve against the target origin, map `ws(s):` onto the HTTP
 * scope origin, refuse anything outside `allowedOrigins`, and pin a same-origin `Origin` header.
 * `resolve` substitutes host mint handles into outbound frames (identity for RPC callers). The request is first
 * validated through `normalizeProveWsCall` (the one `kovo.ws` call-shape path).
 */
export function planProveWebsocket(
  call: CodingProveWsInput,
  scope: { readonly targetOrigin: string; readonly allowedOrigins: ReadonlySet<string> },
  resolve: (text: string) => string,
): BrokerWebsocketRequest {
  const input = normalizeProveWsCall(call)
  const url = new URL(resolve(input.url), scope.targetOrigin)
  if (url.protocol === 'ws:') url.protocol = 'http:'
  else if (url.protocol === 'wss:') url.protocol = 'https:'
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new ProveWsRequestError(
      'invalid_request',
      `kovo.ws: unsupported scheme "${url.protocol}"`,
    )
  }
  if (!scope.allowedOrigins.has(url.origin)) {
    throw new ProveWsRequestError('off_scope', `origin "${url.origin}" is outside allowedOrigins`)
  }
  const persona = typeof input.persona === 'string' ? input.persona.trim() : ''
  const base: BrokerWebsocketRequest = {
    origin: url.origin,
    pathAndQuery: `${url.pathname}${url.search}`,
    originHeader: url.origin,
    ...(headersOf(input.headers, resolve) ?? {}),
    ...(persona && persona !== 'anonymous' ? { persona } : {}),
    ...(typeof input.timeoutMs === 'number' &&
    Number.isFinite(input.timeoutMs) &&
    input.timeoutMs > 0
      ? { timeoutMs: Math.floor(input.timeoutMs) }
      : {}),
  }
  if (isGraphqlWsDialect(input.protocol)) {
    return { ...base, graphqlSubscription: graphqlPlanOf(input.protocol, input, resolve) }
  }
  const sendMessages = [input.initMessage, input.subscribeMessage, ...(input.messages ?? [])]
    .filter(m => m !== undefined)
    .map(m => resolve(frameText(m)))
  return {
    ...base,
    ...(typeof input.protocol === 'string' && input.protocol.trim().length > 0
      ? { subprotocols: [input.protocol.trim()] }
      : {}),
    ...(sendMessages.length > 0 ? { sendMessages } : {}),
  }
}

/** Project a broker result into the script-facing outcome, scrubbing every frame and error string. */
export function projectProveWebsocket(
  res: BrokerWebsocketResult,
  scrub: (text: string) => string,
): CodingProveWsOutcome {
  return Object.freeze({
    connected: res.connected,
    upgradeStatus: res.upgradeStatus,
    subprotocol: res.subprotocol,
    frames: Object.freeze(
      res.frames.map(f => Object.freeze({ direction: f.direction, data: scrub(f.data) })),
    ),
    closeCode: res.closeCode,
    error: res.error === null ? null : scrub(res.error),
    graphqlWs: res.graphqlWs,
  })
}

// ---------------------------------------------------------------------------------------------
// External-HTTP adapters
// ---------------------------------------------------------------------------------------------

export interface CodingProveTraversalInput {
  readonly assetPath: string
  readonly controlPath?: string
  readonly cleanTwinPath?: string
  readonly indicator: ExternalTraversalIndicator
}

interface ExternalPreGateResult {
  readonly reasonCode: string
  readonly hint: string
}

/** Run one external static-traversal differential through the host's brokered HTTP exchange. */
export async function runProveTraversal(
  origin: string,
  input: CodingProveTraversalInput,
  requestPage: ExternalTraversalFetch,
): Promise<ExternalStaticTraversalWitness> {
  if (!input || typeof input.assetPath !== 'string' || !input.indicator) {
    throw new TypeError('kovo.externalTraversal requires assetPath and indicator')
  }
  const probe = await runExternalStaticTraversalProbe({
    origin,
    assetPath: input.assetPath,
    ...(typeof input.controlPath === 'string' ? { controlPath: input.controlPath } : {}),
    ...(typeof input.cleanTwinPath === 'string' ? { cleanTwinPath: input.cleanTwinPath } : {}),
    indicator: input.indicator,
    requestPage,
  })
  return buildExternalStaticTraversalWitness(probe, input.indicator)
}

/**
 * Fail-closed pre-gate: every traversal differential the script ran must hold. `null` = defer to the kernel.
 */
export function traversalPreGate(
  traversals: readonly ExternalStaticTraversalWitness[],
): ExternalPreGateResult | null {
  const broken = traversals.find(w => !w.differentialHeld)
  if (!broken) return null
  return {
    reasonCode: 'external_traversal_differential_failed',
    hint: `external traversal rejected: ${broken.rejections.join(', ') || 'no_marker_match'}`,
  }
}
