/**
 * C17 Live Broker Egress — HTTP, synchronized race burst, WebSocket transport adapters,
 * verbatim `hostExchangeId` + `arm` recording, and `HostFactLog` mirroring (split from `live-adapters.ts`).
 */
import { tryStore } from '../core/fx/try-store.ts'
import type { Phase1AbortSignal, Phase2AbortSignal } from '../core/lifecycle/phase-signals.ts'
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
  type BrokerWebsocketResult,
  type Grant,
} from '../boundary/transport/broker.ts'
import {
  HostQuarantinedError,
  sendThroughHostBreaker,
  UNPARSABLE_ORIGIN_REASON,
  type HostBreakerHooks,
  type OriginBudgetBreaker,
} from '../boundary/transport/origin-budget-breaker.ts'
import {
  octetFaithfulResponseBody,
  responseBinaryCustodyOf,
  responseCredentialAttestationOf,
  responseForkSessionOf,
  responseEgressAttestationOf,
  responseEvidenceInvalidOf,
  responseHeaderCustodyOf,
  responsePersonaSessionOf,
  responseSessionDoubtOf,
  responseTrailersOf,
  responseWireRequestAttestationOf,
} from '../boundary/transport/broker-response-custody.ts'
import { personaRoutingHeaders } from '../boundary/custody/vault-secret-needles.ts'
import { egressUniverseOf, exchangeUniverseIdOf } from '../core/ids/exchange-universe.ts'
import { isCrudMutationMethod } from '../core/http/crud-methods.ts'
import {
  asRawCallerHeaders,
  asScrubbedOutboundHeaders,
  sentHeaderFields,
} from '../core/http/header-planes.ts'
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
  factWireRequestHeaders,
  recordedRequestBody,
  requestBinaryPayloads,
  requestBodyTextView,
} from '../boundary/transport/broker-wire-body.ts'
import { projectExactScrubbedWireView } from './live-wire-body.ts'
import { attestBinaryUpload } from '../verify/coding-prove/support/binary-upload-attestation.ts'
import { brokerRoundIdOf, roundSessionBrokerHandle } from '../broker-session-isolation.ts'
import {
  hostCookieCustodyBrokerFields,
  hostCustodyFactStamps,
} from '../boundary/transport/broker-host-cookie-custody.ts'
import { factRequestHeadersWithRawCookie } from './live-egress-cookie-custody.ts'
import { currentWireSecrets } from '../boundary/transport/broker-exact-wire-view.ts'
import type { GridPrincipal } from './proxy-grid.ts'
import type { WireTemplateCatalog } from './wire-template-catalog.ts'
import { sendEgressDispatch, wsConversationCustody } from './live-egress-dispatch.ts'
import {
  factActorWitnessOf,
  recordLiveRoleDenialWitness,
  stampLiveEgressExchange,
  roleDenialLedgerOf,
  type LiveRoleDenialSink,
} from './live-egress-witness-fields.ts'
import type { ExchangeOriginKind } from '../evidence-provenance.ts'
import type { ProveExchangeStamper } from '../verify/coding-prove/prove-exchange-custody.ts'
import type { OriginDispatch } from '../verify/coding-prove/prove-origin-dispatch-ledger.ts'
import { sendRecordedWsConversation, wsHostHooksOf } from '../verify/coding-prove/prove-ws-fact.ts'
import { bodyTruncatedMark } from '../verify/coding-prove/prove-web-response.ts'
import type {
  HopCustody,
  RuntimeForkDial,
  RuntimeHopRound,
  RuntimeHostCookieCustody,
  RuntimeRoundCaller,
} from '../core/ports/kovo-scan-runtime.ts'
import type { RuntimeHostExecMint } from '../core/ports/kovo-scan-runtime-http.ts'
import { workerAssignmentIdOf } from './coding-swarm/seam-worker-identity.ts'

import {
  buildPathAndQuery,
  executeV9BrokerWebSocket,
  type V9QuiesceHold,
  type V9WebSocketCapableBroker,
  type V9WebSocketTransport,
} from './live-egress-ws.ts'

export { sessionExpiredOf } from './live-egress-witness-fields.ts'
export {
  executeV9BrokerWebSocket,
  type V9QuiesceHold,
  type V9WebSocketCapableBroker,
  type V9WebSocketRequest,
  type V9WebSocketTransport,
  type V9WsQuiesce,
} from './live-egress-ws.ts'

export type V9CsrfMode = 'auto' | 'omit'
export type V9EngineHttpRequest = EngineHttpRequest & {
  readonly csrfMode?: V9CsrfMode
  readonly followRedirects?: boolean
  /** Prove-host post-revocation hop: the broker returns an expired-session response without re-auth + retry. */
  readonly disableAutoReauth?: boolean
  /** Prove-host rate-limit probe hop: the broker returns a 429 as-is and never waits out its Retry-After. */
  readonly rawRateLimitProbe?: true
  /** Prove-host ablation decoy: the session jar absorbs nothing of the response. */
  readonly discardResponseCookies?: true
  /** DJ-AFL S3b prove-host readback bracket: raw `Cookie` fact custody (+ a frozen-fork cookie stand-in). */
  readonly hostCookieCustody?: RuntimeHostCookieCustody
  readonly forkDial?: RuntimeForkDial // P5C prove-host fork dial: the broker dials the fork, the URL stays canonical
  /** Host custody stamper (prove-host minted challenges), bound to the recorded exchange id in the fact log. */
  readonly hostCustody?: ProveExchangeStamper
  /** The sending prove round's host canary ledger plaintexts (`attestBinaryUpload`); absent = no prove round's hop. */
  readonly roundMints?: readonly string[]
  /** The vault values the host itself substituted into this hop (`RuntimeHttpRequest.hostVaultSecrets`); absent = none. */
  readonly hostVaultSecrets?: readonly string[]
  /** The round's evaluation challenges this hop carries (`RuntimeHttpRequest.execMints`); absent = none. */
  readonly execMints?: readonly RuntimeHostExecMint[]
  /** The sending round, whichever of its jars (`session`) the hop rides: one egress judge serves all of them. */
  readonly round: RuntimeHopRound
  /** C47-MWPI W1-S5: the prove round's held `EXCLUSIVE_PROVE` quiesce lease (its hops re-enter it on the broker). */
  readonly quiesce?: V9QuiesceHold
  /** C93 M1: a non-lease hop's host-stamped caller: its worker-scoped broker assignment (jar budget + quiesce). */
  readonly caller?: RuntimeRoundCaller
  /** EP-W1 M4c telemetry only: the host surface sending this hop (absent = counted `fact_log.origin_kind.unstamped`). */
  readonly originKind?: ExchangeOriginKind
  /** Host-stamped hop custody: a `shared_explore` hop's local-lab state change must be host-classified non-destructive. */
  readonly hopCustody: HopCustody
}
export interface V9EgressCtx {
  /** The run graph on the signal of the phase this egress serves (the scan's own, or the review's). */
  readonly host: Omit<LiveRunGraph, 'signal'> & {
    readonly signal: Phase1AbortSignal | Phase2AbortSignal
  }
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
  /** Same-tenant live role-denial store: fed every fact-logged exchange. */
  readonly liveRoleDenial?: LiveRoleDenialSink
  readonly disposableObjects: RunDisposableObjectPort // P24-BS1b: run-created object custody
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

type RunLimitHost = Pick<V9EgressCtx['host'], 'runtime'> & {
  readonly storage: Pick<V9EgressCtx['host']['storage'], 'checkBudgetExceeded'>
  readonly signal: AbortSignal
}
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
    const isSpent = (): boolean => host.storage.checkBudgetExceeded(runId, 'session_ends')
    return settling && !isSpent() ? null : 'timed_out'
  }
  return host.storage.checkBudgetExceeded(runId, 'session_ends')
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
    body: requestBodyTextView(req),
    multipartParts: req.multipartParts,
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
      ...(req.discardResponseCookies === true ? { discardResponseCookies: true } : {}),
      hopCustody: req.hopCustody,
      ...(req.execMints !== undefined ? { execMints: req.execMints } : {}),
      ...(req.roundMints !== undefined ? { roundMints: req.roundMints } : {}),
      ...(req.hostVaultSecrets !== undefined ? { hostVaultSecrets: req.hostVaultSecrets } : {}),
      egress: {
        plane: 'script_http',
        roundId: brokerRoundIdOf(req.round),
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
const viaHostBreaker = async <T>(
  e: V9EgressCtx,
  rawOrigin: string,
  forkDial: RuntimeForkDial | null,
  send: () => Promise<T>,
): Promise<T> => {
  const scope = e.breaker.dialScope(rawOrigin, forkDial)
  if (scope === null) throw new HostQuarantinedError(rawOrigin, UNPARSABLE_ORIGIN_REASON, false)
  return sendThroughHostBreaker(e.breaker, scope, hostBreakerHooks(e), send)
}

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
  return async (persona, req, quiesce, exchangeId, round, forkDial, caller) => {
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
        wsConversationCustody(e, actor, exchangeId, forkDial),
        { ...req, originHeader: req.originHeader ?? req.origin },
        sent =>
          viaHostBreaker(e, sent.origin, forkDial, () =>
            executeV9BrokerWebSocket(broker, e.grant, signal, e.secrets, {
              ...{ runId: e.run.id, round },
              // The jar key `toBrokerRequest` gives the round's HTTP hops: the held lease's worker, else the caller's.
              assignmentId:
                quiesce.kind === 'round_lease'
                  ? quiesce.hold.workerId
                  : workerAssignmentIdOf(e.assignmentId, caller),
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
              ...{ quiesce, forkDial },
            }),
          ),
      )
    } finally {
      deadline.dispose()
    }
    const gqlEnd = res.graphqlWs?.end
    const gqlCut = gqlEnd?.kind === 'cut' ? gqlEnd.by : null
    const frameBudget = res.receivedFrames >= B.maxFrames || gqlCut === 'event_budget'
    const byteBudget = res.totalBytes >= B.maxBytes || gqlCut === 'byte_budget'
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
    reqHeaders: plane.headers,
    ...(plane.credentialFingerprint !== null
      ? { credentialFingerprint: plane.credentialFingerprint }
      : {}),
  }
  const callerHeaders = asRawCallerHeaders(sent.headers ?? {})
  const sentBody = recordedRequestBody(req, sentHeaderFields(plane.headers))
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
    attribution: {
      workerId: sent.assignmentId,
      forkId: exchangeUniverseIdOf(egressUniverseOf(req.forkDial)),
    },
  })
  host.trace.count('swarm.exchange.host_id_passthrough')
  // The exchange is on the wire and recorded: a route the inventory refused is logged, never a failed send.
  tryStore('endpoint_not_stored', `${res.method} ${res.origin}`, () =>
    host.storage.noteEndpointProbe({
      runId: run.id,
      scopeRevision: run.scopeRevision,
      origin: res.origin,
      method: res.method,
      pathAndQuery: res.pathAndQuery,
      testedClass: 'v9_option7',
      source: 'surface_probe',
      status: res.status,
    }),
  )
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
    callerRequestHeaders: callerHeaders,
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
    requestHeaders: { ...callerHeaders }, // the body's framing, as the fact below records it
  })
  const fact = e.factLog?.recordExchange({
    ...custody,
    exchangeId: saved.id,
    origin: res.origin,
    method: res.method,
    pathAndQuery: sent.pathAndQuery,
    status: res.status,
    // C10V13-P0-1: the actor's declared routing headers as the broker's scrubbed outbound headers carried them.
    ...hostCustodyFactStamps(
      req.hostCookieCustody,
      factRequestHeadersWithRawCookie(
        factWireRequestHeaders(req, callerHeaders, plane),
        raw?.requestCookie,
        req.hostCookieCustody !== undefined,
      ),
      // The answer as the wire spelled it: a binary body's `factBody` masks what looks like a credential.
      { status: res.status, body: res.bodyTruncated ? '' : traceBody },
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
    ...responseEgressAttestationOf(res),
    timestampMs: clock.startedAt, // hop start (the recorder path's stamp): rate-limit custody reads it verbatim
  })
  if (fact) {
    dispatch?.recorded(fact)
    stampLiveEgressExchange(
      { runId: run.id, trace: host.trace, storage: host.storage },
      { exchangeId: saved.id, fact, originKind: req.originKind, usePersona, res },
    )
  }
  if (fact && e.liveRoleDenial)
    recordLiveRoleDenialWitness(e.liveRoleDenial, egressUniverseOf(req.forkDial), host.trace, {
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
      requestHeaders: callerHeaders, // a template to send again: the broker adds its own each time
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
      requestHeaders: callerHeaders, // what the caller asked to read or write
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
        ...((res.redirectPaths?.length ?? 0) > 0 && res.finalPathAndQuery !== undefined
          ? { landedUrl: `${res.finalOrigin}${res.finalPathAndQuery}` }
          : {}),
        bodyTruncated: res.bodyTruncated,
        ...responseBinaryCustodyOf(res),
        ...responseTrailersOf(res),
        ...responseHeaderCustodyOf(res),
        ...responseCredentialAttestationOf(res),
        ...responseForkSessionOf(res),
        ...responseWireRequestAttestationOf(req.headers, sent, res),
        ...responseEgressAttestationOf(res),
        ...responseEvidenceInvalidOf(res),
        ...responseSessionDoubtOf(res),
        ...responsePersonaSessionOf(res),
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
      ledgerOrder: e.liveRoleDenial
        ? (roleDenialLedgerOf(e.liveRoleDenial, egressUniverseOf(req.forkDial))?.dispatchOrder() ??
          0)
        : 0,
    }
    // Dispatch-order mark: `queued` at send, re-stamped when the quiesce barrier admits the hop (parked = off the wire).
    const slot: { dispatch: OriginDispatch | null } = { dispatch: null }
    try {
      const res = await viaHostBreaker(e, req.origin, req.forkDial ?? null, () =>
        sendEgressDispatch(e, brokerReq, slot),
      )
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
