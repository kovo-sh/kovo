/**
 * C17 Live Broker Egress — HTTP, synchronized race burst, WebSocket transport adapters,
 * verbatim `hostExchangeId` + `arm` recording, and `HostFactLog` mirroring (split from `live-adapters.ts`).
 */
import type { RunDisposableObjectPort } from '../boundary/transport/run-disposable-objects.ts'
import { feedDisposableObjects } from './live-egress-disposable.ts'
import {
  assertNoCrossTenantSelfGrant,
  CROSS_TENANT_SELF_GRANT_BLOCKED_EVENT,
  CrossTenantSelfGrantBlocked,
  selfGrantGuardIndexFor,
} from '../verify/cross-tenant-self-grant-guard.ts'
import {
  type BrokerExchangeResult,
  type BrokerHttpRequest,
  type BrokerWebsocketRequest,
  type BrokerWebsocketSend,
  type BrokerWebsocketResult,
  type Grant,
} from '../boundary/transport/broker.ts'
import {
  sendThroughHostBreaker,
  type HostBreakerHooks,
  type OriginBudgetBreaker,
} from '../boundary/transport/origin-budget-breaker.ts'
import {
  responseBinaryCustodyOf,
  responseCredentialAttestationOf,
  responseEgressAttestationOf,
  responseEvidenceInvalidOf,
  responseHeaderCustodyOf,
  responseTrailersOf,
  responseWireRequestAttestationOf,
} from '../boundary/transport/broker-response-custody.ts'
import { octetFaithfulResponseBody } from '../boundary/transport/broker-octet-text.ts'
import { personaRoutingHeaders } from '../boundary/custody/vault-secret-needles.ts'
import { isCrudMutationMethod } from '../core/http/crud-methods.ts'
import { asRawCallerHeaders, asScrubbedOutboundHeaders } from '../core/http/header-planes.ts'
import type { GraphqlWsSubscriptionPlan } from '../boundary/transport/ws-broker.ts'
import type { WsOutboundMessage } from '../boundary/transport/broker-ws.ts'
import { RUNTIME_PROVE_WS_BUDGETS } from '../core/budgets/run-safety-budgets-transport.ts'
import type { HostFactLog } from '../host-fact-log.ts'
import {
  stripSyntheticOperationFragment,
  SyntheticWireTargetError,
  translateSyntheticWireTarget,
} from '../protocol/wire-target.ts'
import { classifyPersonaMetadata } from '../persona-privilege.ts'
import type { NamedSecret } from '../redact.ts'
import { runLimitErrorOf } from './run-limit-error.ts'
import type { Run } from '../store.ts'
import {
  liveExchangeWallClock,
  ownScopeOfRecorded,
  registerBaselineIdsFromExchange,
  type HostCanaryMintRecord,
} from '../verify/coding-prove/support/host-tenancy-helpers.ts'
import {
  captureV9ExchangeCustody,
  decodeRecordedResponseJson,
  isPersonaOwnedHeader,
  personaVaultHeaderNames,
  stripNamedSecrets,
  type HostExchangeCustodyMeta,
} from './exchange-custody-helpers.ts'
import {
  normalizeHttpMethod,
  tryJson,
  type LiveRunGraph,
  type V9LiveMetrics,
  type V9TerminationReason,
} from './live-bootstrap.ts'
import { assertV9BrokerAdmissible } from './live-seam-helpers.ts'
import {
  attachRawCapture,
  type EngineHttpRequest,
  type EngineHttpResponse,
  type NonProbeArm,
  type RawResponseCapture,
} from './engine-contracts.ts'
import {
  hasDuplicateJsonKey,
  type RecordedRequestExchange,
} from '../core/ports/recorded-exchange.ts'
import {
  brokerBodyFields,
  projectExactScrubbedWireView,
  factWireRequestHeaders,
  recordedRequestBody,
  requestBinaryPayloads,
  requestBodyTextView,
} from './live-wire-body.ts'
import { attestBinaryUpload } from '../verify/coding-prove/support/binary-upload-attestation.ts'
import { roundSessionBrokerHandle } from '../broker-session-isolation.ts'
import {
  factRequestHeadersWithRawCookie,
  hostCookieCustodyBrokerFields,
} from './live-egress-cookie-custody.ts'
import { currentWireSecrets } from '../boundary/transport/broker-exact-wire-view.ts'
import type { GridPrincipal } from './proxy-grid.ts'
import type { WireTemplateCatalog } from './wire-template-catalog.ts'
import { sendEgressDispatch, wsConversationCustody } from './live-egress-dispatch.ts'
import {
  factActorWitnessOf,
  recordLiveRoleDenialWitness,
  stampLiveEgressExchange,
  type LiveRoleDenialSink,
} from './live-egress-witness-fields.ts'
import type { ExchangeOriginKind } from '../evidence-provenance.ts'
import type { ProveExchangeStamper } from '../verify/coding-prove/prove-exchange-custody.ts'
import type { OriginDispatch } from '../verify/coding-prove/prove-origin-dispatch-ledger.ts'
import { sendRecordedWsConversation, wsHostHooksOf } from '../verify/coding-prove/prove-ws-fact.ts'
import type { WsHostHooks } from '../verify/coding-prove/prove-ws-fact.ts'
import { bodyTruncatedMark } from '../verify/coding-prove/prove-web-response.ts'
import { recordPhysicalEffectCandidate } from '../verify/coding-prove/wire-replay-matrix.ts'
import type {
  HopCustody,
  RuntimeForkDial,
  RuntimeHostCookieCustody,
  RuntimeRoundCaller,
} from '../core/ports/kovo-scan-runtime.ts'
import { workerAssignmentIdOf } from './coding-swarm/seam-worker-identity.ts'

export { sessionExpiredOf } from './live-egress-witness-fields.ts'

export type V9CsrfMode = 'auto' | 'omit'
export type V9EngineHttpRequest = EngineHttpRequest & {
  readonly csrfMode?: V9CsrfMode
  readonly followRedirects?: boolean
  /** Prove-host post-revocation hop: the broker returns an expired-session response without re-auth + retry. */
  readonly disableAutoReauth?: boolean
  /** Prove-host rate-limit probe hop: the broker returns a 429 as-is and never waits out its Retry-After. */
  readonly rawRateLimitProbe?: true
  /** DJ-AFL S3b prove-host readback bracket: raw `Cookie` fact custody (+ a frozen-fork cookie stand-in). */
  readonly hostCookieCustody?: RuntimeHostCookieCustody
  readonly forkDial?: RuntimeForkDial // P5C prove-host fork dial: the broker dials the fork, the URL stays canonical
  /** Host custody stamper (prove-host minted challenges), bound to the recorded exchange id in the fact log. */
  readonly hostCustody?: ProveExchangeStamper
  /** The sending prove round's host canary ledger plaintexts (`attestBinaryUpload`); absent = no prove round's hop. */
  readonly roundMints?: readonly string[]
  /** C47-MWPI W1-S5: the prove round's held `EXCLUSIVE_PROVE` quiesce lease (its hops re-enter it on the broker). */
  readonly quiesce?: V9QuiesceHold
  /** C93 M1: a non-lease hop's host-stamped caller: its worker-scoped broker assignment (jar budget + quiesce). */
  readonly caller?: RuntimeRoundCaller
  /** EP-W1 M4c telemetry only: the host surface sending this hop (absent = counted `fact_log.origin_kind.unstamped`). */
  readonly originKind?: ExchangeOriginKind
  /** Host-stamped hop custody: a `shared_explore` hop's local-lab state change must be host-classified non-destructive. */
  readonly hopCustody: HopCustody
}
/** A held broker quiesce lease: the barrier worker that opened it + its explicit token (never ambient state). */
export interface V9QuiesceHold {
  readonly workerId: string
  readonly leaseToken: string
}
export interface V9WebSocketRequest extends WsHostHooks {
  readonly runId: string
  readonly origin: string
  readonly path: string
  readonly query?: Readonly<Record<string, string>>
  readonly headers?: Readonly<Record<string, string>>
  readonly originHeader?: string
  readonly principalId?: string
  readonly subprotocols?: readonly string[]
  readonly sendMessages?: readonly WsOutboundMessage[]
  readonly graphqlSubscription?: GraphqlWsSubscriptionPlan
  readonly maxFrames?: number
  readonly maxBytes?: number
  readonly timeoutMs?: number
  /** The conversation's origin quiesce admission (a proof round's held lease, or a broker hop lease). */
  readonly quiesce: V9WsQuiesce
}
/** A `kovo.ws` hop on the broker: re-enter the round's held lease (its worker + token) or take a per-hop lease. */
export type V9WsQuiesce =
  | { readonly kind: 'hop_lease' }
  | { readonly kind: 'round_lease'; readonly hold: V9QuiesceHold }
/**
 * The seam's brokered WebSocket port (sandbox `kovo.ws`): `CodingProveHostOptions.sendWebsocket` once the seam's round
 * custody binds a `round_lease` to the round broker's worker (`createSeamRoundCustody`).
 */
export type V9WebSocketTransport = (
  persona: string | null,
  req: BrokerWebsocketRequest,
  quiesce: V9WsQuiesce,
  /** The prove host's host-minted round exchange id: the conversation's one run fact is recorded under it. */
  exchangeId: string,
) => Promise<BrokerWebsocketResult>
/** The broker's one WebSocket exchange entry (`RequestBroker.probeWebsocket`, over the live `BrokerWsSession`). */
export interface V9WebSocketCapableBroker {
  probeWebsocket(
    req: BrokerWebsocketSend,
    grant: Grant,
    signal: AbortSignal,
  ): Promise<BrokerWebsocketResult>
}
export interface V9EgressCtx {
  readonly host: LiveRunGraph
  readonly run: Run
  readonly assignmentId: string
  readonly grant: Grant
  readonly secrets: readonly NamedSecret[]
  readonly metrics: V9LiveMetrics
  readonly recordedExchanges: RecordedRequestExchange[]
  readonly exchangeMeta: Map<string, HostExchangeCustodyMeta>
  readonly principalTiers: ReadonlyMap<string, GridPrincipal['privilegeTier']>
  readonly deadlineMs: RunDeadline
  readonly breaker: OriginBudgetBreaker
  readonly factLog?: HostFactLog
  readonly wireCatalog?: WireTemplateCatalog
  readonly hostMintLedger?: HostCanaryMintRecord[]
  readonly nonProbeArms?: Map<string, NonProbeArm>
  /** Same-tenant live role-denial store + its closed-world page exclusivity: fed every fact-logged exchange. */
  readonly liveRoleDenial?: LiveRoleDenialSink
  readonly disposableObjects: RunDisposableObjectPort // P24-BS1b: run-created object custody
}

function buildPathAndQuery(path: string, query?: Readonly<Record<string, string>>): string {
  const raw = typeof path === 'string' ? path.trim() : ''
  const base = raw.length === 0 ? '/' : raw.startsWith('/') ? raw : `/${raw}`
  if (base.startsWith('//'))
    throw new TypeError(`Invalid protocol-relative path: ${base.slice(0, 80)}`)
  if (!query || Object.keys(query).length === 0) return base
  const u = new URL(base, 'http://kovo.local')
  for (const [k, v] of Object.entries(query)) u.searchParams.set(k, String(v))
  return `${u.pathname}${u.search}`
}
/**
 * GraphQL opId -> transport mount observed on this origin's captured wire exemplars (`POST /metadata#gql:query:x` was
 * served at `/metadata`). An opId seen on two mounts is ambiguous and never re-routes (the caller's base path wins).
 */
function graphqlMountIndexOf(
  catalog: WireTemplateCatalog | undefined,
  origin: string,
): ReadonlyMap<string, string> | undefined {
  if (!catalog || !URL.canParse(origin)) return undefined
  const index = new Map<string, string>()
  const ambiguous = new Set<string>()
  for (const ex of catalog.list({ origin: new URL(origin).origin })) {
    const key = ex.operationKey ?? ''
    const split = stripSyntheticOperationFragment(key.slice(key.indexOf(' ') + 1))
    if (!split.ok || split.suffix?.protocol !== 'gql') continue
    const mount = ex.path.split('?', 1)[0] ?? ''
    const opId = split.suffix.opId
    for (const k of new Set([opId, opId.slice(opId.indexOf(':') + 1)])) {
      if (ambiguous.has(k)) continue
      const prior = index.get(k)
      if (prior === undefined) index.set(k, mount)
      else if (prior !== mount) {
        index.delete(k)
        ambiguous.add(k)
      }
    }
  }
  return index.size > 0 ? index : undefined
}

const hasHeaderCI = (h: Readonly<Record<string, string>>, targetLower: string): boolean =>
  Object.keys(h).some(k => k.toLowerCase() === targetLower)

type RunLimitHost = Pick<LiveRunGraph, 'signal' | 'storage' | 'runtime'>
/**
 * The run deadline an egress hop enforces: a fixed epoch-ms deadline, or a live accessor (e.g. the turn driver's
 * provider-stall-credited `effectiveDeadlineMs`) re-read on every check so credited stalls extend the egress horizon.
 * The settling form keeps serving hops for `settleGraceMs` past it: the run is `timed_out` from the deadline on, but a
 * proof round already in flight may finish (`RunStopGate` admits no new round then, and aborts the stragglers).
 */
export type RunDeadline =
  | number
  | (() => number)
  | { readonly atMs: () => number; readonly settleGraceMs: number }
function resolveRunDeadline(deadline: RunDeadline): { atMs: number; settleGraceMs: number } {
  if (typeof deadline === 'number') return { atMs: deadline, settleGraceMs: 0 }
  if (typeof deadline === 'function') return { atMs: deadline(), settleGraceMs: 0 }
  return { atMs: deadline.atMs(), settleGraceMs: deadline.settleGraceMs }
}
export function checkRunLimit(
  host: RunLimitHost,
  runId: string,
  metrics: V9LiveMetrics,
  deadline: RunDeadline,
): V9TerminationReason | null {
  const latched = metrics.terminationReason
  if (latched !== 'completed' && latched !== 'timed_out') return latched
  if (host.signal.aborted)
    return latched === 'timed_out' ? latched : (metrics.terminationReason = 'aborted')
  const { atMs, settleGraceMs } = resolveRunDeadline(deadline)
  const now = host.runtime.wallNow()
  if (latched === 'timed_out' || now >= atMs) {
    metrics.terminationReason = 'timed_out' // the run's outcome from its deadline on, settling or not
    const settling = settleGraceMs > 0 && now < atMs + settleGraceMs
    return settling && !host.storage.checkBudgetExceeded(runId) ? null : 'timed_out'
  }
  return host.storage.checkBudgetExceeded(runId)
    ? (metrics.terminationReason = 'budget_exhausted')
    : null
}
export function assertRunLimit(
  host: RunLimitHost,
  runId: string,
  metrics: V9LiveMetrics,
  deadline: RunDeadline,
): void {
  const reason = checkRunLimit(host, runId, metrics, deadline)
  // Typed refusal (`run_duration_limit` / `run_budget_limit` / `run_aborted`): never an untyped transport error.
  if (reason !== null && reason !== 'completed') throw runLimitErrorOf(reason)
}

export function toBrokerRequest(
  e: Pick<V9EgressCtx, 'run' | 'assignmentId' | 'grant' | 'secrets' | 'wireCatalog'>,
  req: V9EngineHttpRequest,
  onRaw: (raw: RawResponseCapture) => void,
  timeoutMs?: number,
): { brokerReq: BrokerHttpRequest & { readonly assignmentId: string }; usePersona: boolean } {
  const persona = req.principalId ? e.grant.personas?.get(req.principalId) : undefined
  const usePersona = Boolean(req.principalId && persona)
  const method = normalizeHttpMethod(req.method)
  // Synthetic opKey suffixes (`#gql:` / `#next-action:` / ...) never reach the wire, with or without a query record.
  const rawPath = typeof req.path === 'string' ? req.path : ''
  const mounts = rawPath.includes('#gql:')
    ? graphqlMountIndexOf(e.wireCatalog, req.origin)
    : undefined
  const wire = translateSyntheticWireTarget({
    method,
    path: rawPath,
    headers: req.headers,
    body: req.body ?? null,
    ...(mounts ? { graphqlMountIndex: mounts } : {}),
  })
  if (!wire.ok) throw new SyntheticWireTargetError(wire)
  const vaultNames = personaVaultHeaderNames(persona, req.origin)
  const headers: Record<string, string> = Object.fromEntries(
    Object.entries(wire.headers).filter(
      ([k]) => !usePersona || !isPersonaOwnedHeader(k.toLowerCase(), vaultNames),
    ),
  )
  assertV9BrokerAdmissible(
    e.grant.personas,
    req.origin,
    usePersona ? req.principalId : undefined,
    headers,
  )
  const pathAndQuery = buildPathAndQuery(wire.path, req.query)
  // Zero-FP: a persona naming another tenant's scan persona in a create/replace write is refused (0 egress).
  assertNoCrossTenantSelfGrant(selfGrantGuardIndexFor(e.grant.personas), {
    personaHandle: usePersona ? req.principalId : null,
    method,
    url: pathAndQuery,
    bodyText: requestBodyTextView(req),
  })
  // CSRF + same-origin Origin bind every authenticated mutation AND an anonymous mutation riding its round jar: that
  // jar is never a persona clone, so it replays only tokens the anonymous round itself harvested (no vault custody).
  const bindsCsrf =
    req.csrfMode !== 'omit' &&
    isCrudMutationMethod(method) &&
    (usePersona || req.session !== undefined)
  if (bindsCsrf) {
    const sameOrigin = URL.canParse(req.origin)
      ? new URL(req.origin).origin
      : req.origin.trim().replace(/\/+$/, '')
    if (!hasHeaderCI(headers, 'origin')) headers.Origin = sameOrigin
    if (!hasHeaderCI(headers, 'referer')) headers.Referer = `${sameOrigin}/`
  }
  return {
    usePersona,
    brokerReq: {
      origin: req.origin,
      method,
      pathAndQuery,
      headers,
      ...brokerBodyFields(req),
      ...(usePersona && req.principalId ? { persona: req.principalId } : {}),
      // Round-isolated jar: Set-Cookie / CSRF captured on any method (GET included) stays inside this session key.
      ...(req.session !== undefined ? { session: roundSessionBrokerHandle(req.session) } : {}),
      // A header-credential persona's jar can still hold a passive server session (`sessionid` + `csrftoken`
      // Set-Cookie) that the framework CSRF-checks once it rides the request; an anonymous form post is checked too.
      ...(bindsCsrf ? { csrfBind: true } : {}),
      ...(timeoutMs !== undefined && timeoutMs > 0 ? { timeoutMs } : {}),
      ...(typeof req.followRedirects === 'boolean' ? { followRedirects: req.followRedirects } : {}),
      ...(req.disableAutoReauth === true ? { disableAutoReauth: true } : {}),
      ...(req.rawRateLimitProbe === true ? { rawRateLimitProbe: true } : {}),
      hopCustody: req.hopCustody,
      egress: {
        plane: 'script_http',
        roundId: req.session !== undefined ? roundSessionBrokerHandle(req.session) : null,
      },
      ...hostCookieCustodyBrokerFields(req.hostCookieCustody),
      ...(req.forkDial ? { forkDial: req.forkDial } : {}),
      runId: e.run.id,
      // A held lease's hops present its worker (the barrier rejects a token under another worker) and its token.
      ...(req.quiesce
        ? { assignmentId: req.quiesce.workerId, leaseToken: req.quiesce.leaseToken }
        : { assignmentId: workerAssignmentIdOf(e.assignmentId, req.caller) }),
      scopeRevision: e.run.scopeRevision,
      secrets: e.secrets,
      onRawResponse: onRaw,
    },
  }
}

export async function executeV9BrokerWebSocket(
  broker: V9WebSocketCapableBroker,
  grant: Grant,
  signal: AbortSignal,
  secrets: readonly NamedSecret[],
  req: V9WebSocketRequest,
): Promise<BrokerWebsocketResult> {
  const persona = req.principalId ? grant.personas?.get(req.principalId) : undefined
  const usePersona = persona !== undefined
  const vaultNames = personaVaultHeaderNames(persona, req.origin)
  const headers = Object.fromEntries(
    Object.entries(req.headers ?? {}).filter(
      ([k]) => !usePersona || !isPersonaOwnedHeader(k.toLowerCase(), vaultNames),
    ),
  )
  assertV9BrokerAdmissible(
    grant.personas,
    req.origin,
    usePersona ? req.principalId : undefined,
    headers,
  )
  const wsPath = stripSyntheticOperationFragment(req.path)
  if (!wsPath.ok) throw new SyntheticWireTargetError(wsPath)
  return broker.probeWebsocket(
    {
      origin: req.origin,
      pathAndQuery: buildPathAndQuery(wsPath.path, req.query),
      originHeader: req.originHeader ?? req.origin,
      headers,
      ...(usePersona && req.principalId ? { persona: req.principalId } : {}),
      ...(req.subprotocols ? { subprotocols: [...req.subprotocols] } : {}),
      ...(req.sendMessages ? { sendMessages: [...req.sendMessages] } : {}),
      ...(req.graphqlSubscription ? { graphqlSubscription: req.graphqlSubscription } : {}),
      ...(req.maxFrames !== undefined ? { maxFrames: req.maxFrames } : {}),
      ...(req.maxBytes !== undefined ? { maxBytes: req.maxBytes } : {}),
      ...(req.timeoutMs !== undefined ? { timeoutMs: req.timeoutMs } : {}),
      // A proof round's WS hop re-enters its held lease (never waits on its own exclusive hold).
      ...(req.quiesce.kind === 'round_lease' ? { quiesceHold: req.quiesce.hold } : {}),
      ...wsHostHooksOf(req),
      custody: {
        kind: 'run',
        ...{ runId: req.runId, roundId: null, lane: null },
        ...{ allowSessionDestructive: false, forkDial: null },
      },
      secrets,
    },
    grant,
    signal,
  )
}

/** Send-seam hooks; quarantine telemetry carries the attested worker identity (one worker = one assignment). */
const hostBreakerHooks = (e: V9EgressCtx): HostBreakerHooks => ({
  aborted: () => e.host.signal.aborted,
  emitQuarantined: (msg, detail) => {
    try {
      e.host.storage.event(e.run.id, 'host.quarantined', msg, {
        assignmentId: e.assignmentId,
        workerId: e.assignmentId,
        ...detail,
      })
    } catch {
      /* ignore */
    }
  },
})
const viaHostBreaker = <T>(e: V9EgressCtx, origin: string, send: () => Promise<T>): Promise<T> =>
  sendThroughHostBreaker(e.breaker, origin, hostBreakerHooks(e), send)

/** A refused seam WebSocket request (thrown before any dial); `code` is the structured reason. */
class V9WebSocketRefused extends Error {
  readonly code: string
  constructor(code: string, message: string) {
    super(message)
    this.name = 'V9WebSocketRefused'
    this.code = code
  }
}

/**
 * The seam's brokered WebSocket port (`kovo.ws` on the production seam): the run grant's persona auth, the host
 * timeout breaker (tarpit quarantine), the registered `RUNTIME_PROVE_WS_BUDGETS` envelope (frame / byte caps,
 * clamped wall clock), socket teardown on run abort or deadline, and a `HostFactLog` record per conversation.
 * An unconfigured persona is refused before any dial (never silently downgraded to anonymous).
 */
export function createV9BrokerWebSocketTransport(e: V9EgressCtx): V9WebSocketTransport {
  const broker: V9WebSocketCapableBroker = e.host.broker
  const B = RUNTIME_PROVE_WS_BUDGETS
  return async (persona, req, quiesce, exchangeId) => {
    assertRunLimit(e.host, e.run.id, e.metrics, e.deadlineMs)
    const actor = persona && persona !== 'anonymous' ? persona : null
    if (actor && !e.grant.personas?.has(actor)) {
      throw new V9WebSocketRefused('unknown_persona', `"${actor}" is not a configured run persona`)
    }
    const timeoutMs = Math.max(1, Math.min(req.timeoutMs ?? B.defaultTimeoutMs, B.maxTimeoutMs))
    const deadline = e.host.runtime.deadline(timeoutMs + B.admissionGraceMs)
    let res: BrokerWebsocketResult
    try {
      const signal = AbortSignal.any([e.host.signal, deadline.signal])
      e.metrics.probesSent += 1
      res = await sendRecordedWsConversation(
        wsConversationCustody(e, actor, exchangeId),
        { ...req, originHeader: req.originHeader ?? req.origin },
        sent =>
          viaHostBreaker(e, sent.origin, () =>
            executeV9BrokerWebSocket(broker, e.grant, signal, e.secrets, {
              runId: e.run.id,
              origin: sent.origin,
              path: sent.pathAndQuery,
              originHeader: sent.originHeader ?? sent.origin,
              ...(sent.headers ? { headers: sent.headers } : {}),
              ...(actor ? { principalId: actor } : {}),
              ...(sent.subprotocols ? { subprotocols: sent.subprotocols } : {}),
              ...(sent.sendMessages ? { sendMessages: sent.sendMessages } : {}),
              ...(sent.graphqlSubscription
                ? { graphqlSubscription: sent.graphqlSubscription }
                : {}),
              ...wsHostHooksOf(sent),
              maxFrames: B.maxFrames,
              maxBytes: B.maxBytes,
              timeoutMs,
              quiesce,
            }),
          ),
      )
    } finally {
      deadline.dispose()
    }
    const gql = res.graphqlWs?.outcome
    const frameBudget = res.receivedFrames >= B.maxFrames || gql === 'frame_budget_exhausted'
    const byteBudget = res.totalBytes >= B.maxBytes || gql === 'byte_budget_exhausted'
    if (frameBudget || byteBudget) {
      // Never-silent envelope accounting (secret-free: counts and budget names only).
      e.host.storage.event(
        e.run.id,
        'broker.ws_budget_reached',
        'WebSocket conversation hit its envelope',
        {
          assignmentId: e.assignmentId,
          frameBudget,
          byteBudget,
          receivedFrames: res.receivedFrames,
          totalBytes: res.totalBytes,
        },
      )
    }
    return res
  }
}

function recordV9Exchange(
  e: V9EgressCtx,
  req: V9EngineHttpRequest,
  usePersona: boolean,
  sent: Pick<BrokerHttpRequest, 'headers' | 'pathAndQuery' | 'csrfBind'> & {
    readonly assignmentId: string
  },
  wire: BrokerExchangeResult,
  raw: RawResponseCapture | null,
  sent0: { readonly atMs: number; readonly ledgerOrder: number },
  dispatch: OriginDispatch | null,
): EngineHttpResponse {
  const { host, run, assignmentId, secrets } = e
  const actorPersona = usePersona ? (wire.personaHandle ?? req.principalId ?? null) : null
  const pRec = actorPersona ? e.grant.personas?.get(actorPersona) : undefined
  // The broker's scrubbed outbound plane plus the actor's vault routing attestation. Every custody plane below reads
  // its headers + pre-redaction fingerprint (a non-digest fingerprint fails closed before anything records).
  const plane = asScrubbedOutboundHeaders({
    headers: wire.reqHeaders,
    routingHeaders: pRec ? personaRoutingHeaders(pRec) : {},
    credentialFingerprint: wire.credentialFingerprint ?? null,
  })
  const { credentialFingerprint: _unvalidated, ...wireRest } = wire
  const res: BrokerExchangeResult = {
    ...wireRest,
    reqHeaders: { ...plane.headers },
    ...(plane.credentialFingerprint !== null
      ? { credentialFingerprint: plane.credentialFingerprint }
      : {}),
  }
  const callerHeaders = asRawCallerHeaders(sent.headers ?? {})
  const sentBody = recordedRequestBody(req, plane.headers)
  // The fact keeps a binary wire body as a digest only: attest its carried canaries while the sent bytes are in hand.
  const binaryUploadCanariesCarried = attestBinaryUpload(
    requestBinaryPayloads(req),
    req.roundMints ?? [],
  )
  // Read the host clock once, as the response lands: the fact log's startedAt/endedAt is the clock OOB custody binds to.
  const clock = liveExchangeWallClock({ sentAtMs: sent0.atMs, durationMs: res.durationMs })
  e.metrics.probesSent += 1
  const saved = host.exchangeRecorder.record({
    assignmentId,
    exchange: res,
    secrets,
    requestedPersona: req.principalId,
    // The hop's per-worker broker assignment (`toBrokerRequest`): concurrent swarm workers never share one `worker_id`.
    attribution: { workerId: sent.assignmentId },
  })
  host.trace.count('swarm.exchange.host_id_passthrough')
  host.storage.noteEndpointProbe({
    runId: run.id,
    scopeRevision: run.scopeRevision,
    origin: res.origin,
    method: res.method,
    pathAndQuery: res.pathAndQuery,
    testedClass: 'v9_option7',
    source: 'surface_probe',
    status: res.status,
  })
  // A broker-cut body carries the reserved `x-kovo-truncated` mark on every custody plane (fact log, recorded exchange,
  // role-denial ledger) and is never decoded as complete JSON: the seal reads it as a cut capture (fail closed).
  const traceBody = raw?.body ?? res.body,
    traceHeaders = { ...(raw?.headers ?? res.respHeaders), ...bodyTruncatedMark(res) }
  const factBody = octetFaithfulResponseBody(res) ?? traceBody // C10V3-RC1: counts the wire's octets
  const reqJson = hasDuplicateJsonKey(req.body) ? undefined : tryJson(req.body)
  const respJson = res.bodyTruncated
    ? undefined
    : decodeRecordedResponseJson(tryJson(traceBody), traceHeaders, traceBody, res.origin)
  const principalTier =
    e.principalTiers.get((req.principalId ?? 'anon').trim().toLowerCase()) ?? null
  const { recorded, meta } = captureV9ExchangeCustody({
    exchangeId: saved.id,
    usePersona,
    principalId: req.principalId ?? null,
    principalTier,
    sentRequestHeaders: callerHeaders,
    sentPathAndQuery: sent.pathAndQuery,
    secrets,
    requestBody: sentBody,
    requestJson: reqJson,
    responseBody: factBody,
    responseJson: respJson,
    responseHeaders: traceHeaders,
    timestampMs: clock.endedAt,
    brokerResult: res,
  })
  e.exchangeMeta.set(saved.id, meta)
  if (req.arm) e.nonProbeArms?.set(saved.id, req.arm)
  e.recordedExchanges.push(recorded)
  feedDisposableObjects(e.disposableObjects, req, res, respJson, saved.id)
  const custody = req.hostCustody?.({
    exchangeId: saved.id,
    origin: res.origin,
    method: res.method,
    pathAndQuery: sent.pathAndQuery,
    requestBody: sentBody ?? null,
    requestHeaders: { ...callerHeaders },
  })
  const fact = e.factLog?.recordExchange({
    ...custody,
    exchangeId: saved.id,
    origin: res.origin,
    method: res.method,
    pathAndQuery: sent.pathAndQuery,
    status: res.status,
    // C10V13-P0-1: the actor's declared routing headers as the broker's scrubbed outbound headers carried them.
    requestHeaders: factRequestHeadersWithRawCookie(
      factWireRequestHeaders(req, callerHeaders, plane),
      raw?.requestCookie,
      req.hostCookieCustody !== undefined,
    ),
    rawRequestBody: sentBody ?? null,
    ...(binaryUploadCanariesCarried ? { binaryUploadCanariesCarried } : {}),
    responseHeaders: traceHeaders,
    rawResponseBody: factBody,
    // DJ-RCP FIX2 (CE-21): a cut raw `Set-Cookie` line seals the fact's `Set-Cookie` plane `Unobserved`.
    ...(res.responseSetCookieHeaderTruncated === true
      ? { responseSetCookieHeaderTruncated: true }
      : {}),
    ...factActorWitnessOf(actorPersona, pRec, usePersona, res),
    // The hop's arm (kernel-read via `resolveCanonicalArm`); its origin kind is telemetry beside the fact, never in it.
    sessionRole: req.arm ?? 'probe',
    durationMs: res.durationMs,
    startedAt: clock.startedAt,
    endedAt: clock.endedAt,
    timestampMs: clock.startedAt, // hop start (the recorder path's stamp): rate-limit custody reads it verbatim
  })
  if (fact) {
    dispatch?.recorded(fact)
    stampLiveEgressExchange(
      { runId: run.id, trace: host.trace, storage: host.storage },
      { exchangeId: saved.id, fact, originKind: req.originKind, usePersona, res },
    )
    if (e.factLog && req.originKind === 'explore')
      recordPhysicalEffectCandidate({ factLog: e.factLog, source: 'explore_egress', fact })
  }
  if (fact && e.liveRoleDenial)
    recordLiveRoleDenialWitness(e.liveRoleDenial, {
      factLogSeq: fact.seq,
      exchangeId: saved.id,
      res,
      sent,
      actorPersona,
      actorTenant: pRec?.tenantRef ?? null,
      loginUrl: pRec?.loginConfig?.loginUrl ?? null,
      dispatchedAfter: sent0.ledgerOrder,
      requestBody: sentBody ?? null,
      responseHeaders: traceHeaders,
      responseBody: factBody,
      traceBody,
    })
  if (res.status >= 200 && res.status < 400) {
    const ownerPersona = res.personaHandle ?? req.principalId ?? 'anon',
      ownerRec = e.grant.personas?.get(ownerPersona)
    e.wireCatalog?.record({
      origin: res.origin,
      method: res.method,
      path: res.pathAndQuery,
      requestHeaders: sent.headers ?? {},
      ...(req.body !== undefined ? { requestBody: req.body } : {}),
      responseStatus: res.status,
      responseHeaders: res.respHeaders,
      responseBody: res.body,
      personaLabel: ownerPersona,
      hostExchangeId: saved.id,
      secrets,
    })
    registerBaselineIdsFromExchange(e.hostMintLedger, {
      exchangeId: saved.id,
      seq: e.recordedExchanges.length,
      method: res.method,
      status: res.status,
      pathAndQuery: res.pathAndQuery,
      requestHeaders: sent.headers,
      requestBody: req.body,
      responseJson: respJson,
      actorPersona: ownerPersona,
      actorTenant:
        ownerRec?.tenantRef ?? (ownerRec ? classifyPersonaMetadata(ownerRec).tenants[0] : null),
      ownScope: () =>
        e.grant.personas
          ? ownScopeOfRecorded(e.grant.personas, e.recordedExchanges)(ownerPersona)
          : undefined,
    })
  }
  // Agent wire view: exact-value scrub of Kovo's persona secrets (current grant credentials and vault cookies the target
  // rotated via Set-Cookie included) over the raw capture; target-returned tokens stay readable. Without a capture it
  // falls back to the broker-redacted body.
  const exact = currentWireSecrets({
    secrets,
    personas: e.grant.personas,
    rotation: {
      persona: res.personaHandle,
      rawHeaders: traceHeaders,
      vaultCookieNames: res.wireCredentialProvenance?.vaultCookieNames ?? [],
    },
  })
  return projectExactScrubbedWireView(
    attachRawCapture(
      {
        status: res.status,
        exchangeId: saved.id,
        headers: res.respHeaders,
        bodyText: stripNamedSecrets(res.body, secrets),
        bodyTruncated: res.bodyTruncated,
        ...responseBinaryCustodyOf(res),
        ...responseTrailersOf(res),
        ...responseHeaderCustodyOf(res),
        ...responseCredentialAttestationOf(res),
        ...responseWireRequestAttestationOf(req.headers, sent, res),
        ...responseEgressAttestationOf(res),
        ...responseEvidenceInvalidOf(res),
        durationMs: res.durationMs,
        stateMutated: isCrudMutationMethod(res.method) && res.status >= 200 && res.status < 300,
      },
      raw ? { ...withoutRequestCookie(raw), secrets: exact } : null,
    ),
  )
}

/** Emit `broker.cross_tenant_self_grant_blocked` (secret-free) for a host-refused self-grant, then rethrow. */
function buildGuarded<T>(e: V9EgressCtx, build: () => T): T {
  try {
    return build()
  } catch (err) {
    if (err instanceof CrossTenantSelfGrantBlocked) {
      try {
        e.host.storage.event(e.run.id, CROSS_TENANT_SELF_GRANT_BLOCKED_EVENT, err.code, {
          assignmentId: e.assignmentId,
          ...err.telemetry(),
        })
      } catch {
        /* storage closed: the refusal itself still propagates */
      }
    }
    throw err
  }
}

export const createV9BrokerTransport =
  (e: V9EgressCtx): ((req: V9EngineHttpRequest) => Promise<EngineHttpResponse>) =>
  async (req: V9EngineHttpRequest): Promise<EngineHttpResponse> => {
    assertRunLimit(e.host, e.run.id, e.metrics, e.deadlineMs)
    let raw: RawResponseCapture | null = null
    const { brokerReq, usePersona } = buildGuarded(e, () =>
      toBrokerRequest(
        e,
        req,
        r => {
          raw = r
        },
        e.breaker.requestTimeoutMs,
      ),
    )
    // n14: ledger host order read synchronously at send (before any quiesce park: earlier = conservative).
    const sent0 = {
      atMs: e.host.runtime.wallNow(),
      ledgerOrder: e.liveRoleDenial?.ledger.dispatchOrder() ?? 0,
    }
    // Dispatch-order mark: `queued` at send, re-stamped when the quiesce barrier admits the hop (parked = off the wire).
    const slot: { dispatch: OriginDispatch | null } = { dispatch: null }
    try {
      const res = await viaHostBreaker(e, req.origin, () => sendEgressDispatch(e, brokerReq, slot))
      return recordV9Exchange(e, req, usePersona, brokerReq, res, raw, sent0, slot.dispatch)
    } finally {
      slot.dispatch?.settle()
    }
  }

/** The response-only raw capture a script view seals (the host's raw `Cookie` rides the fact log alone). */
function withoutRequestCookie(raw: RawResponseCapture): RawResponseCapture {
  const { requestCookie: _hostOnly, ...response } = raw
  return response
}
