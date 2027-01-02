/**
 * Section 3.2 transport SPI (Wave 2 stream W2-A, `boundary/transport`).
 *
 * One declarative pipeline drives every brokered exchange, whatever the protocol:
 *
 *   EXCHANGE_PIPELINE.before (in order)
 *     -> per hop: HOP_PIPELINE (in order; `wire` dispatches to the registered protocol `Transport`)
 *   EXCHANGE_PIPELINE.after (reverse order)
 *     -> PROJECTORS (in order)
 *   EXCHANGE_PIPELINE.onError / finalize (reverse order, entered stages only)
 *
 * Every stage declares the protocols it runs for in `appliesTo`. Those tables record how H1 and
 * WS differ TODAY (H1 alone re-admits every redirect hop, binds CSRF tokens and follows redirects;
 * WS resolves vault headers during admission, has no session jar or re-auth retry, and closes its
 * kill-switch scope once the wire call returns). A stage that does not apply to a protocol is skipped
 * and recorded in `ctx.meta.skipped`; the tables are the single place to read or change that.
 *
 * Stages are either INTRINSIC (logic lives here: kill-switch guard/scope, wire dispatch, WS exchange
 * normalization) or BOUND (the logic needs broker-private state such as session jars, vault secrets,
 * circuit breakers and approvals, so `RequestBroker` supplies it per exchange through
 * `ctx.hooks.stages[name]`). `./pipeline.ts` fails closed when an applicable bound stage has no hook,
 * or when a hook is supplied for a stage whose `appliesTo` excludes the protocol, so the declared
 * tables and the live broker paths cannot drift apart silently.
 *
 * Confinement (WS-20, `tests/boundaries.test.ts`, `tests/contract-egress-gateway.test.ts`): this
 * module and `./pipeline.ts` / `./transports/*` never dial the network and never touch
 * `EgressGateway.egress*`. Wire calls go through the delegates `RequestBroker` injects.
 */
import type { SlotRefusal } from './broker-errors.ts'
import { KillSwitchTrippedError } from '../../kill-switch.ts'
import type { GlobalKillSwitch } from '../../kill-switch.ts'
import type {
  BrokerExchangeResult,
  BrokerHttpRequest,
  BrokerWebsocketSend,
  BrokerWebsocketResult,
  Grant,
  PublicAddress,
  RawHttpResponse,
  Transport as HttpWireTransport,
  WebsocketTransport,
} from './broker.ts'
import type { AdmittedHop } from '../../core/ports/egress-judge.ts'
import { websocketResultToExchange } from './wire-helpers.ts'
import type { GraphqlWsSubscriptionPlan } from './ws-broker.ts'

// ---------------------------------------------------------------------------------------------
// Protocols & per-exchange context
// ---------------------------------------------------------------------------------------------

export type Protocol = 'h1' | 'ws'

/** Every protocol the pipeline serves; a transport registry must cover each one exactly once. */
// @syntactic-regex: wire-grammar RFC 9112 / RFC 6455 transport protocols (h1 | ws) — closed registry
export const PROTOCOLS: readonly Protocol[] = Object.freeze(['h1', 'ws'] as const)

/** Options the broker's HTTP wire transport (`Transport` in `./broker.ts`) accepts per hop. */
export type HttpWireOptions = NonNullable<Parameters<HttpWireTransport>[3]>
/**
 * Options the broker's WebSocket wire transport accepts per probe, including the required live session hooks
 * (`broker-ws-session.ts` `WsLiveHooks`: per-frame origin quiesce gate + live Plane-1 wire timeline).
 */
export type WebsocketWireOptions = Parameters<WebsocketTransport>[3]
/** Raw WebSocket wire outcome (pre-redaction frames + upgrade metadata). */
export type WebsocketWireResult = Awaited<ReturnType<WebsocketTransport>>

/** Protocol-tagged request input of one exchange. */
export type ExchangeRequest =
  | {
    readonly protocol: 'h1'
    readonly http: BrokerHttpRequest
    readonly grant: Grant
    /** Caller/run signal (before kill-switch binding). */
    readonly signal: AbortSignal
  }
  | {
    readonly protocol: 'ws'
    readonly websocket: BrokerWebsocketSend
    readonly grant: Grant
    readonly signal: AbortSignal
  }

/** Per-hop wire request staged by the hop stages and consumed by the protocol `Transport`. */
export type WireRequest = WireRequestBase & (
  | {
    readonly protocol: 'h1'
    readonly options: HttpWireOptions
  }
  | {
    readonly protocol: 'ws'
    readonly options: WebsocketWireOptions
    /** GraphQL-over-WS subscription conversation (`ws-broker.ts`); `null` for raw frame probes. */
    readonly graphqlWs: GraphqlWsSubscriptionPlan | null
  }
)

interface WireRequestBase {
  readonly url: URL
  readonly address: PublicAddress
  /** The live egress judge's ticket for this hop (`openWire` holds the dial to it). */
  readonly admitted: AdmittedHop
  readonly deadline: AbortSignal
  /** Origin recorded in the `allowed` audit entry (H1: hop origin; WS: admitted origin). */
  readonly auditOrigin: string
}

/** Normalized wire response of the current hop. */
export type WireResponse =
  | { readonly protocol: 'h1'; readonly raw: RawHttpResponse }
  | { readonly protocol: 'ws'; readonly raw: WebsocketWireResult }

/** Tracked per-hop state. `index` 0 is the initial request; n is the n-th followed redirect. */
export interface HopState {
  index: number
  /** Highest hop index the exchange may reach (H1: redirect limit; WS: 0). */
  readonly limit: number
  /** Set by `redirect-follow` when another hop must run. */
  next: 'done' | 'redirect'
  /** Current hop target / method / pinned address (mirrored from the staged wire request). */
  url: URL | null
  method: string | null
  pinnedAddress: PublicAddress | null
  /** Origins dialed so far, in hop order. */
  readonly origins: string[]
  /** Staged wire request for the current hop (cleared when the next hop starts). */
  wire: WireRequest | null
  /** Concurrency / rate-limit lease of the current hop; released by `wire` on every exit path. */
  release: (() => void) | null
  readonly startedAt: number
}

/** Live kill-switch binding of one exchange (`kill-switch-scope`). */
export interface KillSwitchScope {
  /** Caller signal bound to the tenant kill switch; every later deadline derives from it. */
  readonly signal: AbortSignal
  readonly release: () => void
  /** False once released; errors raised after release are never translated. */
  active: boolean
}

/** Deterministic stage trace for observability and tests. */
export interface PipelineTrace {
  readonly executedExchangeInterceptors: string[]
  readonly executedHopInterceptors: string[]
  readonly executedProjectors: string[]
  readonly skipped: Array<{ name: string; protocol: Protocol; reason: string }>
  /** Set when a stage completed the exchange early (e.g. a re-auth retry produced the result). */
  shortCircuit: { by: string; reason: string } | null
  /** Typed-at-use extension bag for cross-stage coordination. */
  readonly bag: Map<string, unknown>
}

export type ExchangeStageName =
  | 'kill-switch-guard'
  | 'request-admission'
  | 'kill-switch-scope'
  | 'auth-mutation'
  | 'session-binding'
export type HopStageName =
  | 'hop-preflight'
  | 'dns-pin'
  | 'credential-injection'
  | 'csrf-binding'
  | 'rate-limit-lease'
  | 'wire'
  | 'response-capture'
  | 'session-refresh'
  | 'cookie-jar-capture'
  | 'redirect-follow'
export type ProjectorName = 'second-order-canary-scan' | 'redaction-projection' | 'websocket-exchange-normalization'
export type StageName = ExchangeStageName | HopStageName | ProjectorName

/** Stages whose logic lives in this SPI; every other stage is bound per exchange by the broker. */
/** Stages the pipeline runs itself (never broker-bound); the single source of `IntrinsicStageName`. */
export const INTRINSIC_STAGE_NAMES = [
  'kill-switch-guard',
  'kill-switch-scope',
  'wire',
  'websocket-exchange-normalization',
] as const
export type IntrinsicStageName = (typeof INTRINSIC_STAGE_NAMES)[number]
export type BoundStageName = Exclude<StageName, IntrinsicStageName>

export type StageHook = (ctx: ExchangeCtx) => void | Promise<void>

/** The stages that may end an exchange because a hop got no slot; `null`: it goes on. */
type SlotStageName = 'rate-limit-lease' | 'session-refresh'
type SlotStageHook = (ctx: ExchangeCtx) => Promise<SlotRefusal | null>

/** Broker-supplied stage implementations for one exchange. */
export interface ExchangeHooks {
  readonly stages: Readonly<
    Partial<
      Record<Exclude<BoundStageName, SlotStageName>, StageHook> &
        Record<SlotStageName, SlotStageHook>
    >
  >
  /** Wire-failure accounting (circuit breaker); runs before the wire error propagates unchanged. */
  readonly onWireError: ((ctx: ExchangeCtx, error: unknown) => void) | null
  /** Hop-limit overflow handler; must throw (the broker raises `BrokerDenied`). */
  readonly onHopLimit: ((ctx: ExchangeCtx) => never) | null
  /** Runs last on every exit path: releases what the exchange still holds (its wire deadline timer). */
  readonly onSettled: (() => void) | null
}

export interface ExchangeDeps {
  readonly killSwitch: GlobalKillSwitch
  readonly transports: TransportRegistry
}

/** Rich per-exchange pipeline context. */
export interface ExchangeCtx {
  readonly protocol: Protocol
  readonly request: ExchangeRequest
  readonly deps: ExchangeDeps
  readonly hooks: ExchangeHooks
  readonly hop: HopState
  killSwitch: KillSwitchScope | null
  response: WireResponse | null
  /** Projected exchange (H1 directly; WS via `websocket-exchange-normalization`). */
  result: BrokerExchangeResult | null
  /** Projected WebSocket probe result (WS only). */
  websocketResult: BrokerWebsocketResult | null
  readonly meta: PipelineTrace
}

// ---------------------------------------------------------------------------------------------
// Stage / transport contracts
// ---------------------------------------------------------------------------------------------

interface StageDescriptor<N extends StageName> {
  readonly name: N
  readonly appliesTo: readonly Protocol[]
  /** Human-readable statement of what the stage does today (per protocol where they differ). */
  readonly summary: string
}

export interface HopInterceptor extends StageDescriptor<HopStageName> {
  run(ctx: ExchangeCtx): Promise<SlotRefusal | null | void> | void
}

export interface ExchangeInterceptor extends StageDescriptor<ExchangeStageName> {
  before?(ctx: ExchangeCtx): Promise<void> | void
  after?(ctx: ExchangeCtx): Promise<void> | void
  /** May throw a replacement error; otherwise the original error propagates unchanged. */
  onError?(ctx: ExchangeCtx, error: unknown): Promise<void> | void
  /** Runs on every exit path once `before` completed. */
  finalize?(ctx: ExchangeCtx): Promise<void> | void
}

export interface ExchangeProjector extends StageDescriptor<ProjectorName> {
  project(ctx: ExchangeCtx): Promise<void> | void
}

/** Protocol wire transport: sends `ctx.hop.wire` and stores the outcome in `ctx.response`. */
export interface Transport {
  readonly protocol: Protocol
  send(ctx: ExchangeCtx): Promise<void>
}

export type TransportRegistry = ReadonlyMap<Protocol, Transport>

/** Narrow port over the broker capabilities consumers rely on (`RequestBroker implements BrokerPort`). */
export interface BrokerPort {
  executeHttp(req: BrokerHttpRequest, grant: Grant, signal: AbortSignal): Promise<BrokerExchangeResult>
  probeWebsocket(req: BrokerWebsocketSend, grant: Grant, signal: AbortSignal): Promise<BrokerWebsocketResult>
  disposeRun(runId: string): void
}

// ---------------------------------------------------------------------------------------------
// Kill-switch scope policy (intrinsic stages)
// ---------------------------------------------------------------------------------------------

export interface KillSwitchScopePolicy {
  /** On error, re-assert the tenant kill switch when it is active (H1 `withKillSwitch` semantics). */
  readonly reassertWhenActive: boolean
  /** Release the binding as soon as the wire call succeeds (WS); otherwise at exchange end. */
  readonly releaseAfterWire: boolean
}

/** Today's per-protocol kill-switch scope semantics, frozen. */
export const KILL_SWITCH_SCOPE_POLICY: Readonly<Record<Protocol, KillSwitchScopePolicy>> = Object.freeze({
  h1: Object.freeze({ reassertWhenActive: true, releaseAfterWire: false }),
  ws: Object.freeze({ reassertWhenActive: false, releaseAfterWire: true }),
})

function tenantOf(ctx: ExchangeCtx): string | null {
  return ctx.request.grant.tenantId ?? null
}

/** Release the exchange's kill-switch binding (idempotent). */
export function closeKillSwitchScope(ctx: ExchangeCtx): void {
  const scope = ctx.killSwitch
  if (!scope || !scope.active) return
  scope.active = false
  scope.release()
}

/** Run a bound stage hook; `./pipeline.ts` has already verified that the hook exists. */
function bound(name: Exclude<BoundStageName, SlotStageName>): StageHook {
  return ctx => hookOf(ctx, name)(ctx)
}
function boundSlot(name: SlotStageName): SlotStageHook {
  return ctx => hookOf(ctx, name)(ctx)
}

function hookOf<N extends BoundStageName>(ctx: ExchangeCtx, name: N) {
  const hook = ctx.hooks.stages[name]
  if (!hook) throw new Error(`transport pipeline: stage "${name}" has no hook for protocol ${ctx.protocol}`)
  return hook
}

// ---------------------------------------------------------------------------------------------
// Declarative pipeline tables (frozen)
// ---------------------------------------------------------------------------------------------

/**
 * Shared `appliesTo` protocol tuples for the stage tables below: every stage references one of these frozen
 * tuples instead of re-declaring an inline literal list per stage (`PROTOCOL_TUPLES_ALL` is `PROTOCOLS`).
 */
const PROTOCOL_TUPLES_ALL: readonly Protocol[] = PROTOCOLS
/** Frozen, `PROTOCOLS`-ordered sub-tuple selected by an exhaustive per-protocol predicate. */
const protocolsWhere = (keep: Readonly<Record<Protocol, boolean>>): readonly Protocol[] =>
  Object.freeze(PROTOCOLS.filter(p => keep[p]))
const PROTOCOL_TUPLES_HTTP = protocolsWhere({ h1: true, ws: false })
const PROTOCOL_TUPLES_WS_ONLY = protocolsWhere({ h1: false, ws: true })

export const EXCHANGE_PIPELINE: readonly ExchangeInterceptor[] = Object.freeze([
  Object.freeze<ExchangeInterceptor>({
    name: 'kill-switch-guard',
    appliesTo: PROTOCOL_TUPLES_HTTP,
    summary: 'Fail fast on a tripped tenant kill switch before admission (WS checks when the scope binds).',
    before: ctx => ctx.deps.killSwitch.assertAllowed(tenantOf(ctx)),
  }),
  Object.freeze<ExchangeInterceptor>({
    name: 'request-admission',
    appliesTo: PROTOCOL_TUPLES_ALL,
    summary: 'Grant + RequestAdmissionEngine scope/approval/denylist admission (H1 prepare the request, ' +
      'reusing a batch/race/re-auth pre-admission; WS also validates subprotocols/Origin and resolves vault headers).',
    before: bound('request-admission'),
  }),
  Object.freeze<ExchangeInterceptor>({
    name: 'kill-switch-scope',
    appliesTo: PROTOCOL_TUPLES_ALL,
    summary: 'Bind the caller signal to the tenant kill switch; translate errors raised while bound into the trip ' +
      'reason (H1 also re-assert an active switch); release at exchange end (WS: right after the wire call).',
    before: ctx => {
      const bound = ctx.deps.killSwitch.bindSignal(ctx.request.signal, tenantOf(ctx))
      ctx.killSwitch = { signal: bound.signal, release: bound.release, active: true }
    },
    onError: ctx => {
      const scope = ctx.killSwitch
      if (!scope) return
      const policy = KILL_SWITCH_SCOPE_POLICY[ctx.protocol]
      if (!scope.active && policy.releaseAfterWire) return
      if (scope.signal.aborted && scope.signal.reason instanceof KillSwitchTrippedError) {
        throw scope.signal.reason
      }
      if (policy.reassertWhenActive && ctx.deps.killSwitch.isActive(tenantOf(ctx))) {
        ctx.deps.killSwitch.assertAllowed(tenantOf(ctx))
      }
    },
    finalize: closeKillSwitchScope,
  }),
  Object.freeze<ExchangeInterceptor>({
    name: 'auth-mutation',
    appliesTo: PROTOCOL_TUPLES_HTTP,
    summary: 'Apply a requested JWT/cookie auth mutation to the prepared request (no WS equivalent).',
    before: bound('auth-mutation'),
  }),
  Object.freeze<ExchangeInterceptor>({
    name: 'session-binding',
    appliesTo: PROTOCOL_TUPLES_HTTP,
    summary: 'Resolve effective persona headers (vault / isolated session), bind the session jar, start the ' +
      'request deadline (WS has no jar; its vault headers resolve during admission).',
    before: bound('session-binding'),
  }),
])

export const HOP_PIPELINE: readonly HopInterceptor[] = Object.freeze([
  Object.freeze<HopInterceptor>({
    name: 'hop-preflight',
    appliesTo: PROTOCOL_TUPLES_HTTP,
    summary: 'Re-check kill switch + deadline (H1 also re-admits every hop through the scope engine and strips ' +
      'persona credentials on cross-origin hops; WS is single-hop and checks inside the wire stage).',
    run: bound('hop-preflight'),
  }),
  Object.freeze<HopInterceptor>({
    name: 'dns-pin',
    appliesTo: PROTOCOL_TUPLES_ALL,
    summary: 'Resolve + SSRF-check target addresses and pin them (H1 reuses race-burst pre-resolution on hop 0 and re-checks scope).',
    run: bound('dns-pin'),
  }),
  Object.freeze<HopInterceptor>({
    name: 'credential-injection',
    appliesTo: PROTOCOL_TUPLES_ALL,
    summary: 'Build outbound headers: vault/persona credentials, jar+vault cookie merge with session-sharing denial ' +
      '(H1), the same login and jar+vault cookie merge on the WS upgrade.',
    run: bound('credential-injection'),
  }),
  Object.freeze<HopInterceptor>({
    name: 'csrf-binding',
    appliesTo: PROTOCOL_TUPLES_HTTP,
    summary: 'Same-origin automatic CSRF token binding (header + form/JSON/multipart field) and wire-credential provenance.',
    run: bound('csrf-binding'),
  }),
  Object.freeze<HopInterceptor>({
    name: 'rate-limit-lease',
    appliesTo: PROTOCOL_TUPLES_ALL,
    summary: 'Acquire the per-origin / per-route / aggregate concurrency + RPS lease (circuit-breaker gated) and stage the wire request.',
    run: boundSlot('rate-limit-lease'),
  }),
  Object.freeze<HopInterceptor>({
    name: 'wire',
    appliesTo: PROTOCOL_TUPLES_ALL,
    summary: 'Dispatch the staged wire request to the registered protocol Transport; record transport failures ' +
      '(H1) and release the lease on every exit path.',
    run: async ctx => {
      const wire = ctx.hop.wire
      if (!wire || wire.protocol !== ctx.protocol) {
        throw new Error(`transport pipeline: no ${ctx.protocol} wire request staged for hop ${ctx.hop.index}`)
      }
      const transport = ctx.deps.transports.get(ctx.protocol)
      if (!transport) throw new Error(`transport pipeline: no transport registered for ${ctx.protocol}`)
      ctx.hop.url = wire.url
      ctx.hop.pinnedAddress = wire.address
      ctx.hop.origins.push(wire.url.origin)
      try {
        await transport.send(ctx)
      } catch (err) {
        ctx.hooks.onWireError?.(ctx, err)
        throw err
      } finally {
        const release = ctx.hop.release
        ctx.hop.release = null
        release?.()
      }
      if (KILL_SWITCH_SCOPE_POLICY[ctx.protocol].releaseAfterWire) closeKillSwitchScope(ctx)
    },
  }),
  Object.freeze<HopInterceptor>({
    name: 'response-capture',
    appliesTo: PROTOCOL_TUPLES_ALL,
    summary: 'Re-check kill switch/scope (H1), audit `observed`, feed status into the origin/route circuit breakers ' +
      '(WS only when an upgrade status exists), build the public observation.',
    run: bound('response-capture'),
  }),
  Object.freeze<HopInterceptor>({
    name: 'session-refresh',
    appliesTo: PROTOCOL_TUPLES_HTTP,
    summary: 'Session-expiry auto re-auth: re-mint persona credentials once and retry the exchange (short-circuits).',
    run: boundSlot('session-refresh'),
  }),
  Object.freeze<HopInterceptor>({
    name: 'cookie-jar-capture',
    appliesTo: PROTOCOL_TUPLES_HTTP,
    summary: 'Store Set-Cookie / CSRF tokens in the isolated session jar and collect retired/transient secrets.',
    run: bound('cookie-jar-capture'),
  }),
  Object.freeze<HopInterceptor>({
    name: 'redirect-follow',
    appliesTo: PROTOCOL_TUPLES_HTTP,
    summary: 'Follow 3xx within the redirect limit: local-lab containment, 301-303 method downgrade, 307/308 ' +
      'exact-target re-authorization, cross-origin header stripping.',
    run: bound('redirect-follow'),
  }),
])

export const PROJECTORS: readonly ExchangeProjector[] = Object.freeze([
  Object.freeze<ExchangeProjector>({
    name: 'second-order-canary-scan',
    appliesTo: PROTOCOL_TUPLES_HTTP,
    summary: 'Scan the final pre-redaction body for second-order canary markers (run-scoped storage).',
    project: bound('second-order-canary-scan'),
  }),
  Object.freeze<ExchangeProjector>({
    name: 'redaction-projection',
    appliesTo: PROTOCOL_TUPLES_ALL,
    summary: 'Redact secrets and project the result: ephemeral-token capture, raw-response host hook, secret matches, ' +
      'body hash, wire-credential provenance (H1); redacted frames + upgrade headers (WS).',
    project: bound('redaction-projection'),
  }),
  Object.freeze<ExchangeProjector>({
    name: 'websocket-exchange-normalization',
    appliesTo: PROTOCOL_TUPLES_WS_ONLY,
    summary: 'Normalize the redacted WebSocket probe result into a `WS` BrokerExchangeResult.',
    project: ctx => {
      if (!ctx.websocketResult) throw new Error('transport pipeline: websocket result missing before normalization')
      ctx.result = websocketResultToExchange(ctx.websocketResult)
    },
  }),
])
