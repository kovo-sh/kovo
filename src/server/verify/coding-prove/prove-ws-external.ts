/**
 * `CodingProveHost` adapters (`layer: verify`, rank 5) for two already-landed boundary capabilities:
 *   - host-brokered WebSocket / GraphQL-over-WS (`kovo.ws`, RPC `ws`) riding the single brokered
 *     `probeWebsocket` path (`boundary/transport/ws-broker.ts`): the host plans the request (scope,
 *     same-origin `Origin`, dialect plan), the injected broker port injects persona auth and redacts;
 *   - external-HTTP verification (`boundary/external`): signed external OOB callback rounds with an inert
 *     control, and the in-band static-traversal differential with a clean twin.
 *
 * Both external adapters are fail-closed pre-gates only: they can add rejections, never confirmations.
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
  correlateExternalCanaryReceipts,
  mintExternalCanaryRound,
  resolveExternalCanaryBrokerConfig,
  runExternalStaticTraversalProbe,
  type ExternalCanaryBrokerConfig,
  type ExternalCanaryBrokerStatus,
  type ExternalCanaryReceipt,
  type ExternalCanaryRound,
  type ExternalStaticTraversalWitness,
  type ExternalTraversalFetch,
  type ExternalTraversalIndicator,
} from '../../boundary/external/index.ts'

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

/**
 * Plan one brokered WebSocket request: resolve against the target origin, map `ws(s):` onto the HTTP
 * scope origin, refuse anything outside `allowedOrigins`, and pin a same-origin `Origin` header.
 * `resolve` substitutes host mint handles into outbound frames (identity for RPC callers).
 */
export function planProveWebsocket(
  input: CodingProveWsInput,
  scope: { readonly targetOrigin: string; readonly allowedOrigins: ReadonlySet<string> },
  resolve: (text: string) => string,
): BrokerWebsocketRequest {
  if (!input || typeof input !== 'object' || typeof input.url !== 'string') {
    throw new ProveWsRequestError('invalid_request', 'kovo.ws requires a request object with a url')
  }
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
  const sendMessages = [input.initMessage, input.subscribeMessage]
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

export interface CodingProveExternalOobOptions {
  /** Operator-resolved config (`resolveExternalCanaryBrokerConfig`); `hmacKey` stays host-side. */
  readonly config: ExternalCanaryBrokerConfig
  /** Pull receipts the external callback plane observed for the minted rounds. */
  readonly fetchReceipts: (
    minted: readonly ExternalCanaryRound[],
  ) => Promise<readonly ExternalCanaryReceipt[]>
  readonly nowMs?: () => number
}

export interface CodingProveTraversalInput {
  readonly assetPath: string
  readonly controlPath?: string
  readonly cleanTwinPath?: string
  readonly indicator: ExternalTraversalIndicator
}

export interface ExternalPreGateResult {
  readonly reasonCode: string
  readonly hint: string
}

/** Per-host external adapter set; per-round state is owned by the caller's `RoundState`. */
export class ProveExternalAdapters {
  readonly oobStatus: ExternalCanaryBrokerStatus | null
  private readonly oob: CodingProveExternalOobOptions | undefined

  constructor(oob: CodingProveExternalOobOptions | undefined) {
    this.oob = oob
    this.oobStatus = oob ? resolveExternalCanaryBrokerConfig(oob.config) : null
  }

  /** `true` when `oobCanary` mints ride the external signed callback plane. */
  get externalOobActive(): boolean {
    return this.oobStatus?.configured === true
  }

  mintOob(runId: string, round: number): ExternalCanaryRound {
    if (!this.oob || !this.oobStatus) throw new Error('external_oob_not_configured:unset')
    return mintExternalCanaryRound({
      status: this.oobStatus,
      signingKey: (this.oob.config.hmacKey ?? '').trim(),
      runId,
      round,
      ...(this.oob.nowMs ? { nowMs: this.oob.nowMs() } : {}),
    })
  }

  async runTraversal(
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
   * Fail-closed pre-gate: any minted external OOB round must verify with the inert control untouched,
   * and every traversal differential the script ran must hold. `null` = defer to the kernel.
   */
  async preGate(
    minted: readonly ExternalCanaryRound[],
    traversals: readonly ExternalStaticTraversalWitness[],
  ): Promise<ExternalPreGateResult | null> {
    const broken = traversals.find(w => !w.differentialHeld)
    if (broken) {
      return {
        reasonCode: 'external_traversal_differential_failed',
        hint: `external traversal rejected: ${broken.rejections.join(', ') || 'no_marker_match'}`,
      }
    }
    if (minted.length === 0 || !this.oob || !this.oobStatus) return null
    let receipts: readonly ExternalCanaryReceipt[]
    try {
      receipts = await this.oob.fetchReceipts(minted)
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err)
      return {
        reasonCode: 'external_oob_receipts_unavailable',
        hint: `external OOB receipt fetch failed: ${msg}`,
      }
    }
    const corr = correlateExternalCanaryReceipts({
      status: this.oobStatus,
      signingKey: (this.oob.config.hmacKey ?? '').trim(),
      minted,
      receipts,
      ...(this.oob.nowMs ? { nowMs: this.oob.nowMs() } : {}),
    })
    if (corr.differentialHeld) return null
    const failed = corr.rounds.find(r => !r.verified)
    const reason =
      corr.inertControlHits > 0 ? 'inert_control_hit' : (failed?.reasonCode ?? 'no_receipt')
    return {
      reasonCode: `external_oob_${reason}`,
      hint: `external OOB correlation failed: ${reason}`,
    }
  }
}
