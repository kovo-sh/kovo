/**
 * Prove-host wire dispatch (`layer: verify`): one brokered `kovo.http` exchange (mint substitution on
 * egress, scope pinning, custody stamping, round recording), the mandatory anonymous control replay (an anonymous
 * WebSocket upgrade for a `kovo.ws` probe), and brokered `kovo.ws` conversations.
 */
import { setTimeout as delay } from 'node:timers/promises'
import type { RuntimeHttpResponse } from '../../core/ports/kovo-scan-runtime.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import {
  decodeProtocolRequest,
  encodeWsFramesJson,
  joinWsFrameTexts,
} from '../../protocol/operation-ir.ts'
import { attestedAnonReplayHeaders } from '../../boundary/transport/broker-request-send.ts'
import { brokerThrottleOf } from '../../boundary/transport/broker-types.ts'
import { TARGET_LOAD_POLICY_DEFAULTS, classifyTargetLoadStatus } from '../../target-load-policy.ts'
import { AUTH_OR_BYPASS_HEADER_RE } from '../../proof-kernel/reflection.ts'
import { proveExchangeStamper } from './prove-exchange-custody.ts'
import { ANONYMOUS_PERSONA } from './persona-aliases.ts'
import { attributeCanaryMints, proveOperationKeyOf } from './prove-tenant-choreography.ts'
import { effectiveRoundSignal } from './prove-round-lifecycle.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import { nextHostTick, recordHostOrder } from './prove-host-order.ts'
import { firstRoleArm, oracleModeContractsOf } from './prove-preflight-linter.ts'
import {
  WS_EXCHANGE_METHOD as WS_METHOD,
  wsFrameTexts,
  wsUpgradeRequestHeaders,
  wsUpgradeResponseHeaders,
} from './prove-ws-fact.ts'
import { ProveHttpTransportError, proveSendFailureOf } from './prove-transport-error.ts'
import { assertNever } from '../../run-status.ts'
import {
  extractHandles,
  parseStructuredProveResponse,
  ProveSandboxApiMisuseError,
  replaceHandlesRaw,
  substituteBodyHandles,
  substituteUrlHandles,
  tryParseJson,
  type ProveHttpRequest,
} from './prove-sandbox-api.ts'
import { queryRecordOf } from './prove-exchange-views.ts'
import {
  mapProveWireBodyText,
  proveWireBodyHandleCarrier,
  proveWireBodyOf,
  proveWireBodyRequestText,
  proveWireBodyTranscript,
  rememberProveWireBody,
  type ProveWireBody,
} from './prove-wire-body.ts'
import {
  normalizeProveWsCall,
  planProveWebsocket,
  ProveWsRequestError,
  projectProveWebsocket,
  type CodingProveWsInput,
  type CodingProveWsOutcome,
  type CodingProveWsSend,
} from './prove-ws-external.ts'
import { roundHopQuiesceOf, type ProveHopQuiesce } from './prove-round-quiesce.ts'
import type { ProveRoundClock } from './prove-realm-microtasks.ts'
import {
  dispatchPersonaOf,
  exchangeCredentialFingerprintOf,
  personaInfoOf,
  type ProveHostCore,
} from './prove-host-core.ts'
import {
  blankMintedSecrets,
  custodyMintsOf,
  hostReasonCodeOf,
  scrubMintedSecretsFromBody,
  type RoundState,
} from './prove-round-state.ts'

/**
 * A pre-wire `BrokerThrottled` deferral (zero bytes left — typically an explore burst's 429 cooldown on the origin) is
 * pacing, never a round failure: the hop waits out `retryAfterMs` (else one circuit backoff base) inside its own round
 * deadline — still holding its `EXCLUSIVE_PROVE` lease — then re-admits with a fresh custody stamp. A retry window
 * that already reaches past the round clock's remaining budget is deferred at once (no doomed sleep): the hop
 * surfaces the typed `BROKER_THROTTLED` fact, never an untyped `transport_error` / `sandbox_timeout`.
 */
async function sendThroughThrottle<T>(
  core: ProveHostCore,
  clock: ProveRoundClock,
  signal: AbortSignal,
  send: () => Promise<T>,
): Promise<T> {
  for (;;) {
    try {
      return await send()
    } catch (err) {
      const throttle = brokerThrottleOf(err)
      if (throttle === null) throw err
      const waitMs =
        throttle.retryAfterMs > 0
          ? throttle.retryAfterMs
          : TARGET_LOAD_POLICY_DEFAULTS.circuitBackoffBaseMs
      const remainingMs = clock.drainTimeoutMs()
      if (remainingMs !== undefined && waitMs >= remainingMs) {
        core.onCounter?.('coding_prove.broker_throttled_deferred')
        throw throttle
      }
      core.onCounter?.('coding_prove.broker_throttled_wait')
      await delay(waitMs, undefined, { signal }).catch(() => {
        throw throttle
      })
    }
  }
}

export async function dispatchExchange(
  core: ProveHostCore,
  state: RoundState,
  requestedPersona: string,
  rawReq: ProveHttpRequest,
  followRedirects = false,
): Promise<RecordedRoundExchange> {
  const prepared = await prepareExchange(core, state, requestedPersona, rawReq, followRedirects)
  let sent: SentExchange
  try {
    // A proof hop rides its round's exclusive origin quiesce lease (acquired on the round's first hop there); an
    // explore hop carries none, so the transport admits it on its own per-hop barrier lease (yielding to proof holds).
    const quiesce = await roundHopQuiesceOf(
      core,
      state,
      prepared.resolvedUrl.origin,
      prepared.signal,
    )
    sent = await sendPreparedExchange(core, state, prepared, quiesce)
  } catch (err) {
    throw proveSendFailureOf(err, 'http')
  }
  return recordPreparedExchange(core, state, prepared, sent)
}

/** One `kovo.http` request resolved for the wire (handles substituted, scope pinned) but not yet sent. */
export interface PreparedExchange {
  readonly persona: string
  readonly rawReq: ProveHttpRequest
  readonly followRedirects: boolean
  readonly signal: AbortSignal
  readonly method: string
  readonly rawHeaders: Readonly<Record<string, string>>
  readonly rawBody: string | undefined
  readonly wireBody: ProveWireBody | undefined
  readonly usedHandles: ReadonlySet<string>
  readonly resolvedHref: string
  readonly resolvedUrl: URL
  readonly resolvedHeaders: Readonly<Record<string, string>>
  readonly resolvedWireBody: ProveWireBody | undefined
  readonly resolvedBody: string | undefined
  readonly postRevocation: boolean
}

/**
 * Everything a hop does before the wire: persona / scope / redirect checks fail closed here, mint handles resolve, and
 * a due pre-probe anonymous control is sent. `kovo.burst` prepares EVERY arm before it releases any of them.
 */
export async function prepareExchange(
  core: ProveHostCore,
  state: RoundState,
  requestedPersona: string,
  rawReq: ProveHttpRequest,
  followRedirects: boolean,
): Promise<PreparedExchange> {
  if (followRedirects && !state.explore) {
    throw new ProveSandboxApiMisuseError(
      'kovo.http: followRedirects is explore-only; a proof exchange pairs one request with its own response',
      "kovo.http(persona, { url, method }) // follow a redirect with a second kovo.http on its 'location'",
    )
  }
  const persona = dispatchPersonaOf(core, requestedPersona)
  const signal = effectiveRoundSignal(state.signal)
  if (signal.aborted) {
    throw new ProveHttpTransportError(
      `round ${state.round} aborted: ${String(signal.reason)}`,
      'round_aborted',
    )
  }
  const method = (rawReq.method ?? 'GET').toUpperCase()
  const rawHeaders: Record<string, string> = {}
  for (const [k, v] of Object.entries(rawReq.headers ?? {})) {
    rawHeaders[k] = String(v)
  }
  const wireBody = proveWireBodyOf(rawReq)
  let rawBody = wireBody ? proveWireBodyTranscript(wireBody) : rawReq.body
  if (rawBody === undefined && rawReq.json !== undefined) {
    rawBody = JSON.stringify(rawReq.json)
    const hasContentType = Object.keys(rawHeaders).some(k => k.toLowerCase() === 'content-type')
    if (!hasContentType) rawHeaders['content-type'] = 'application/json'
  }

  const usedHandles = new Set<string>([
    ...extractHandles(rawReq.url, state.mints),
    ...extractHandles(rawBody, state.mints),
    ...(wireBody ? extractHandles(proveWireBodyHandleCarrier(wireBody), state.mints) : []),
    ...Object.values(rawHeaders).flatMap(v => extractHandles(v, state.mints)),
  ])

  const resolvedHref = substituteUrlHandles(rawReq.url, core.targetOrigin, state.mints)
  const resolvedUrl = new URL(resolvedHref)
  if (!core.allowedOrigins.has(resolvedUrl.origin)) {
    throw new ProveHttpTransportError(
      `origin "${resolvedUrl.origin}" is outside allowedOrigins`,
      'off_scope_origin',
    )
  }
  const resolvedHeaders: Record<string, string> = {}
  for (const [k, v] of Object.entries(rawHeaders)) {
    resolvedHeaders[k] = replaceHandlesRaw(v, state.mints)
  }
  const resolvedWireBody = wireBody
    ? mapProveWireBodyText(wireBody, t => replaceHandlesRaw(t, state.mints))
    : undefined
  const resolvedBody = resolvedWireBody
    ? proveWireBodyRequestText(resolvedWireBody)
    : substituteBodyHandles(rawBody, state.mints)
  if (preProbeControlDue(state, rawReq.role, method, resolvedUrl, resolvedHeaders, resolvedBody))
    await sendPreProbeAnonControl(core, state, method, resolvedHref, resolvedHeaders, resolvedBody)
  const postRevocation = revocationEventRecorded(state)
  if (postRevocation) core.onCounter?.('coding_prove.temporal_revocation.auto_reauth_disabled')
  return {
    ...{
      persona,
      rawReq,
      followRedirects,
      signal,
      method,
      rawHeaders,
      rawBody,
      wireBody,
      usedHandles,
    },
    ...{
      resolvedHref,
      resolvedUrl,
      resolvedHeaders,
      resolvedWireBody,
      resolvedBody,
      postRevocation,
    },
  }
}

/** A hop's response with its BH83 host order stamps (handed to the transport / response landed). */
export interface SentExchange {
  readonly res: RuntimeHttpResponse
  readonly sentOrder: number
  readonly doneOrder: number
}

/** The wire leg of one prepared hop under its resolved quiesce admission (throttle deferrals paced, never failed). */
export async function sendPreparedExchange(
  core: ProveHostCore,
  state: RoundState,
  p: PreparedExchange,
  quiesce: ProveHopQuiesce,
): Promise<SentExchange> {
  let sentOrder = 0
  const res = await sendThroughThrottle(core, state.clock, p.signal, () => {
    // First hand-off wins: a throttled re-admission never narrows the span (fail closed).
    if (sentOrder === 0) sentOrder = nextHostTick(state)
    return core.sendFn(
      p.persona,
      {
        method: p.method,
        url: p.resolvedHref,
        headers: p.resolvedHeaders,
        ...(p.resolvedWireBody ?? {}),
        ...(!p.wireBody && p.resolvedBody !== undefined ? { body: p.resolvedBody } : {}),
        ...(p.rawReq.skipOrigin !== undefined ? { skipOrigin: p.rawReq.skipOrigin } : {}),
        ...(p.rawReq.csrf !== undefined ? { csrf: p.rawReq.csrf } : {}),
        ...(p.followRedirects ? { followRedirects: true } : {}),
        ...(p.postRevocation ? { disableAutoReauth: true } : {}),
        session: state.session,
        ...(quiesce.kind === 'round_lease' ? { leaseToken: quiesce.leaseToken } : {}),
      },
      p.signal,
      // Explore rounds carry zero custody: no stamp is ever minted on the process host oracle.
      state.explore
        ? undefined
        : proveExchangeStamper(
            core.mintOracle,
            custodyMintsOf(state, p.usedHandles),
            p.resolvedWireBody?.multipartParts,
          ),
    )
  })
  return { res, sentOrder, doneOrder: nextHostTick(state) }
}

/** Record one answered hop on the round (seq, exchange id, canary attribution, persona custody). */
export function recordPreparedExchange(
  core: ProveHostCore,
  state: RoundState,
  p: PreparedExchange,
  sent: SentExchange,
): RecordedRoundExchange {
  const { res } = sent
  const { persona, rawReq, resolvedUrl, usedHandles } = p
  // 204 / HEAD / header-less transports: never let an absent body or header map crash the round.
  const resHeaders: Readonly<Record<string, string>> = res.headers ?? {}
  const resBody = typeof res.body === 'string' ? res.body : ''
  const seq = ++state.seq
  const exchangeId = resHeaders[EXCHANGE_ID_HEADER] ?? hostMintedExchangeId(core, state, `x${seq}`)
  const pInfo = personaInfoOf(core, persona)
  const attested = res.credentialFingerprint
  const credFp = exchangeCredentialFingerprintOf(core, persona, { kind: 'http', attested })

  attributeCanaryMints(state.canaries, usedHandles, {
    ...pInfo,
    persona,
    exchangeId,
    seq,
    status: res.status,
    ...(rawReq.role ? { roleTag: rawReq.role } : {}),
  })

  const recorded: RecordedRoundExchange = {
    exchangeId,
    seq,
    origin: resolvedUrl.origin,
    method: p.method,
    path: resolvedUrl.pathname,
    pathAndQuery: `${resolvedUrl.pathname}${resolvedUrl.search}`,
    query: queryRecordOf(resolvedUrl),
    rawRequestUrl: rawReq.url,
    rawRequestHeaders: p.rawHeaders,
    rawRequestBody: p.rawBody,
    requestHeaders: p.resolvedHeaders,
    requestBody: p.resolvedBody,
    requestJson: tryParseJson(p.resolvedBody),
    status: res.status,
    responseHeaders: resHeaders,
    responseBody: resBody,
    responseJson: parseStructuredProveResponse(resBody, resHeaders),
    ...(res.binaryCustody ? { binaryCustody: res.binaryCustody } : {}),
    ...(res.headerCustody ? { headerCustody: res.headerCustody } : {}),
    ...(res.wireRequest ? { wireRequest: res.wireRequest } : {}),
    actorPersona: persona,
    actorTenant: pInfo.tenant,
    actorRole: pInfo.role,
    credentialFingerprint: credFp,
    ...(rawReq.role ? { roleTag: rawReq.role } : {}),
    usedHandles: [...usedHandles],
  }
  rememberProveWireBody(recorded, p.resolvedWireBody)
  recordHostOrder(state, exchangeId, sent.sentOrder, sent.doneOrder)
  state.exchanges.push(recorded)
  return recorded
}

/** Every `temporal_revocation` mode contract (the registry's `revocationEvent` role and its synonyms). */
const TEMPORAL_REVOCATION_MODES = oracleModeContractsOf('temporal_revocation', undefined)

/**
 * True once the round recorded its `temporal_revocation` `revocationEvent` exchange: every later hop is a
 * post-revocation verification arm (`effectAfter`, `postRevokeReplay`, `primaryDeniedCheck`, ...) whose
 * expired-session response IS the evidence, so the transport must return it as-is instead of transparently re-logging
 * the persona in and retrying (a re-minted session would mask an enforced revocation). Pre-revocation arms keep normal
 * broker re-auth, so a stale pre-round session still refreshes before the revocation.
 */
function revocationEventRecorded(state: RoundState): boolean {
  return firstRoleArm(state.exchanges, TEMPORAL_REVOCATION_MODES, 'revocationEvent') !== undefined
}

/**
 * Where a same-operation anonymous control must sit relative to its probe for the kernel that judges it:
 * `after_probe` (read / write tenancy, secondary FK: a post-probe replay), `before_probe` (destructive delete: only the
 * control sent ahead of the probe at dispatch, {@link sendPreProbeAnonControl}, can still reach the victim object;
 * settlement never sends one after it), `any` (the caller's kernel orders the control itself).
 */
export type AnonControlPlacement = 'any' | 'after_probe' | 'before_probe'

/** `keepSecrets`: host-minted plaintexts the control keeps verbatim (the victim object id, the probe's mutation canary). */
export interface AnonControlPlan {
  readonly placement: AnonControlPlacement
  readonly keepSecrets: readonly string[]
}

const ANY_ANON_CONTROL: AnonControlPlan = { placement: 'any', keepSecrets: [] }

function placedFor(placement: AnonControlPlacement, seq: number, probeSeq: number): boolean {
  switch (placement) {
    case 'any':
      return true
    case 'after_probe':
      return seq > probeSeq
    case 'before_probe':
      return seq < probeSeq
    default:
      return assertNever(placement, 'AnonControlPlacement')
  }
}

/** Blank every host-minted secret from a control body except the plan's kept plaintexts. */
function blankUnkeptSecrets(
  body: string | undefined,
  state: RoundState,
  keep: readonly string[],
): string | undefined {
  const kept = new Set(keep)
  const mints = new Map([...state.mints].filter(([, m]) => !kept.has(m.plaintext)))
  return blankMintedSecrets(body, { ...state, mints })
}

/**
 * A destructive tenancy probe's same-object anonymous control must reach the wire BEFORE the probe (the kernel's delete
 * E1 witness sits between anchor and probe; afterwards the object is gone). Host custody facts only: a proof-round
 * `role: 'probe'` request the shared protocol decoder reads as a mutating operation (an opaque Server Action never
 * counts), in a round holding a victimCanary mint and no mutationCanary mint (a write proof always mints one; a delete
 * proof never does).
 */
function preProbeControlDue(
  state: RoundState,
  role: string | undefined,
  method: string,
  url: URL,
  headers: Readonly<Record<string, string>>,
  body: string | undefined,
): boolean {
  if (state.explore || role !== 'probe') return false
  const kinds = new Set(state.canaries.map(c => c.kind))
  if (!kinds.has('victimCanary') || kinds.has('mutationCanary')) return false
  const decoded = decodeProtocolRequest({
    origin: url.origin,
    method,
    path: url.pathname,
    query: queryRecordOf(url),
    headers,
    body, // raw wire bytes: the shared decoder parses JSON itself and flags repeated keys
  })
  return !decoded.isReadOperation && decoded.transport !== 'next-action'
}

/**
 * The pre-probe anonymous control: the probe's resolved request minus credential headers, every host-minted secret
 * blanked from the body except the round's victim canaries (the victim object id the probe addresses). A failed send
 * is counted, never silent, and never blocks the probe; settlement judges the missing control.
 */
async function sendPreProbeAnonControl(
  core: ProveHostCore,
  state: RoundState,
  method: string,
  url: string,
  probeHeaders: Readonly<Record<string, string>>,
  probeBody: string | undefined,
): Promise<void> {
  const victimIds = state.canaries.filter(c => c.kind === 'victimCanary').map(c => c.plaintext)
  const { headers } = attestedAnonReplayHeaders(probeHeaders, undefined, AUTH_OR_BYPASS_HEADER_RE)
  const body = blankUnkeptSecrets(probeBody, state, victimIds)
  core.onCounter?.('coding_prove.anon_control.pre_probe')
  await sendAnonControl(core, state, { method, url, headers, body, role: 'anon' })
}

/**
 * One host-synthesized anonymous control send. An origin-down gateway flap (502–504, edge 52x) is no control verdict,
 * so it earns exactly one immediate resend (never a loop; 2xx / 4xx / 500 stand as sent). A failed send is counted,
 * never silent, and settlement still judges a missing control.
 */
async function sendAnonControl(core: ProveHostCore, state: RoundState, req: ProveHttpRequest) {
  try {
    const first = await dispatchExchange(core, state, ANONYMOUS_PERSONA, req)
    if (classifyTargetLoadStatus(first.status) !== 'origin_down') return
    core.onCounter?.('coding_prove.anon_control.origin_down_resend')
    await dispatchExchange(core, state, ANONYMOUS_PERSONA, req)
  } catch (err) {
    const kind = err instanceof ProveHttpTransportError ? 'transport' : 'error'
    core.onCounter?.(`coding_prove.anon_control_failed.${kind}`)
  }
}

export async function ensureAnonControl(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedRoundExchange,
  plan: AnonControlPlan = ANY_ANON_CONTROL,
): Promise<void> {
  // A `kovo.ws` probe's control is an anonymous WebSocket upgrade of its own plan, never an HTTP request.
  if (probe.method === WS_METHOD) return ensureWsAnonControl(core, state, probe, plan)
  const targetMethod = probe.method.toUpperCase()
  // Multiplexed endpoints (GraphQL, tRPC, Server Actions) share one URL: only an anon call of the probe's own
  // canonical operation counts, so an earlier anonymous login on `POST /graphql` never suppresses the control.
  const targetOp = proveOperationKeyOf({ ...probe, method: targetMethod })
  // Only a control on the plan's side of the probe counts: a script's earlier anon call never stands in for a
  // post-probe one, nor a post-probe call for a delete's pre-probe one.
  const hasSameOpAnon = state.exchanges.some(
    e =>
      e.actorPersona === 'anonymous' &&
      placedFor(plan.placement, e.seq, probe.seq) &&
      e.method === targetMethod &&
      e.pathAndQuery === probe.pathAndQuery &&
      proveOperationKeyOf(e) === targetOp,
  )
  if (hasSameOpAnon) return
  if (plan.placement === 'before_probe') {
    // The destructive probe already ran: a replay now can never witness the object; the kernel judges the gap.
    core.onCounter?.('coding_prove.anon_control.pre_probe_missing')
    return
  }
  // Protocol-faithful control: the probe's headers minus credentials (static auth/bypass names, broker-attested
  // injected names, persona-credential-bearing values) and its body envelope with every host-minted secret blanked
  // except `keepSecrets` (the victim object id and the probe's own attacker mutation canary, which same-object
  // controls need byte-identical), so any framework's framing / legitimacy checks still pass on a public endpoint.
  const fact = evidenceFactLog(core.evidence)?.getExchange(probe.exchangeId)
  const replay = attestedAnonReplayHeaders(probe.requestHeaders, fact, AUTH_OR_BYPASS_HEADER_RE)
  const { headers, attested } = replay
  core.onCounter?.(`coding_prove.anon_control.${attested ? 'attested' : 'unattested'}_replay`)
  const body = isReplaySafeReadMethod(targetMethod)
    ? undefined
    : blankUnkeptSecrets(probe.requestBody, state, plan.keepSecrets)
  const url = `${probe.origin}${probe.pathAndQuery}`
  await sendAnonControl(core, state, { method: targetMethod, url, headers, body, role: 'anon' })
}

/**
 * One brokered WebSocket / GraphQL-over-WS conversation (sandbox `kovo.ws`). Scope and same-origin
 * `Origin` are host-pinned; persona auth + credential scrubbing ride the runtime port; minted secrets
 * are substituted on egress and scrubbed on ingress.
 */
export async function runProveWebsocket(
  core: ProveHostCore,
  args: unknown[],
  state: RoundState,
): Promise<CodingProveWsOutcome> {
  core.onCounter?.('coding_prove.ws.calls')
  const usedHandles = new Set<string>()
  // Every outbound piece (URL, headers, frames) resolves here: its handles are the conversation's custody set.
  const resolve = (t: string): string => {
    for (const handle of extractHandles(t, state.mints)) usedHandles.add(handle)
    return replaceHandlesRaw(t, state.mints)
  }
  const input = normalizeProveWsCall(...args) // (persona, req) | ({ persona?, ... }); misuse fails closed
  // Same persona gate as `kovo.http`: unknown personas fail closed before any wire write.
  let persona: string
  try {
    persona = dispatchPersonaOf(core, input.persona ?? ANONYMOUS_PERSONA)
  } catch (err) {
    const code = hostReasonCodeOf(err) ?? 'unknown_persona'
    throw new ProveHttpTransportError(`kovo.ws: ${(err as Error).message}`, `ws_${code}`)
  }
  let req: ReturnType<typeof planProveWebsocket>
  let wsSend: CodingProveWsSend
  try {
    wsSend = boundWebsocketSendOf(core.ws)
    req = planProveWebsocket(
      { ...input, persona },
      { targetOrigin: core.targetOrigin, allowedOrigins: core.allowedOrigins },
      resolve,
    )
  } catch (err) {
    if (err instanceof ProveWsRequestError) core.onCounter?.(`coding_prove.ws.${err.code}`)
    throw err
  }
  let res: Awaited<ReturnType<CodingProveWsSend>>
  let sentOrder = 0
  const exchangeId = nextWsExchangeId(core, state)
  try {
    const quiesce = await wsQuiesceOf(core, state, req.origin)
    sentOrder = nextHostTick(state)
    res = await wsSend(req.persona ?? null, req, quiesce, exchangeId)
  } catch (err) {
    // Broker refusals (scope, admission, tarpit circuit) are catchable script errors with a structured code.
    throw proveSendFailureOf(err, 'ws')
  }
  const recorded = recordWebsocketExchange(
    core,
    state,
    persona,
    input,
    { exchangeId, req, res, sentOrder },
    usedHandles,
  )
  wsInputsOf(state).set(recorded.exchangeId, { ...input, persona })
  return projectProveWebsocket(res, t => scrubMintedSecretsFromBody(t, state))
}

/**
 * A host-minted round exchange id. One prove host and one run fact log serve every proof call of a run, and every
 * round restarts its `seq` at 0, so the id is scoped by the round's run-unique session (`r1:7`, `explore:3`), never by
 * the round number alone: two proof calls at the same round never mint the same fact-log id.
 */
function hostMintedExchangeId(core: ProveHostCore, state: RoundState, local: string): string {
  return `${core.runId}:${state.session}:${local}`
}

/**
 * A round's next `kovo.ws` exchange id, minted BEFORE the send: the transport records the conversation's one run fact
 * under it (dispatch-ordered, `prove-ws-fact.ts`), and the round exchange carries the same id.
 */
function nextWsExchangeId(core: ProveHostCore, state: RoundState): string {
  const ordinal = (wsOrdinalByRound.get(state) ?? 0) + 1
  wsOrdinalByRound.set(state, ordinal)
  return hostMintedExchangeId(core, state, `ws${ordinal}`)
}

/** One settled `kovo.ws` conversation: its host-minted id, the planned request and the broker result. */
interface SettledWsConversation {
  readonly exchangeId: string
  readonly req: Parameters<CodingProveWsSend>[1]
  readonly res: Awaited<ReturnType<CodingProveWsSend>>
  /** BH83: host order stamp taken when the conversation was handed to the transport. */
  readonly sentOrder: number
}

/**
 * Record a `kovo.ws` conversation as a round exchange (`method: 'WS'`, upgrade status, the upgrade headers it sent,
 * frames, role tag) carrying the handles its outbound pieces substituted; a canary it carried is owner-attributed
 * exactly like a `kovo.http` write. Bodies are the joined frame texts; `requestJson` / `responseJson` carry the frame
 * boundaries (`encodeWsFramesJson`). The run fact is the transport's (`sendRecordedWsConversation`), never recorded here.
 */
function recordWebsocketExchange(
  core: ProveHostCore,
  state: RoundState,
  persona: string,
  input: CodingProveWsInput,
  { exchangeId, req, res, sentOrder }: SettledWsConversation,
  usedHandles: ReadonlySet<string>,
): RecordedRoundExchange {
  recordHostOrder(state, exchangeId, sentOrder, nextHostTick(state))
  const [sentFrames, receivedFrames] = [wsFrameTexts(res, 'sent'), wsFrameTexts(res, 'received')]
  const [sent, received] = [joinWsFrameTexts(sentFrames), joinWsFrameTexts(receivedFrames)]
  const seq = ++state.seq
  const pInfo = personaInfoOf(core, persona)
  const url = new URL(req.pathAndQuery, req.origin)
  const status = res.upgradeStatus ?? 0
  // A 101 upgrade is the accepted conversation; a refused upgrade keeps its status (never owner-attributed).
  attributeCanaryMints(state.canaries, usedHandles, {
    ...pInfo,
    persona,
    exchangeId,
    seq,
    ...(res.connected ? {} : { status }),
    ...(input.role ? { roleTag: input.role } : {}),
  })
  // The upgrade response is target-authored: its `x-kovo-exchange-id` is never a host fact-log id (SL4-04), so the
  // id is always host-minted and the header is dropped from the recorded view.
  const rawHeaders = Object.entries(input.headers ?? {}).map(([k, v]) => [k, String(v)] as const)
  const recorded: RecordedRoundExchange = {
    exchangeId,
    seq,
    origin: req.origin,
    method: WS_METHOD,
    path: url.pathname,
    pathAndQuery: req.pathAndQuery,
    query: queryRecordOf(url),
    rawRequestUrl: input.url,
    // The script's upgrade headers (handles unresolved) and the headers the broker put on the wire (handles resolved,
    // persona credentials redacted): never the planned request, which the egress and broker rewrite.
    rawRequestHeaders: wsUpgradeRequestHeaders({
      headers: Object.fromEntries(rawHeaders),
      ...(req.originHeader ? { originHeader: req.originHeader } : {}),
    }),
    rawRequestBody: sent || undefined,
    requestHeaders: res.requestHeaders,
    requestBody: sent || undefined,
    requestJson: encodeWsFramesJson(sentFrames),
    status,
    responseHeaders: wsUpgradeResponseHeaders(res),
    responseBody: received,
    responseJson: encodeWsFramesJson(receivedFrames),
    actorPersona: persona,
    actorTenant: pInfo.tenant,
    actorRole: pInfo.role,
    credentialFingerprint: exchangeCredentialFingerprintOf(core, persona, { kind: 'ws' }),
    ...(input.role ? { roleTag: input.role } : {}),
    usedHandles: [...usedHandles],
  }
  state.exchanges.push(recorded)
  return recorded
}

/**
 * The anonymous control of a `kovo.ws` probe (`kovo.http` control parity): the probe's own conversation re-planned
 * without persona, its URL and framing headers byte-identical (credential / bypass header names stripped), every
 * host-minted secret blanked from its frames (except the plan's `keepSecrets`), upgraded via
 * `wsSend(null, ...)` and recorded as an `anon` WS exchange. A failed upgrade is counted, never silent; settlement
 * still judges the missing control.
 */
async function ensureWsAnonControl(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedRoundExchange,
  plan: AnonControlPlan,
): Promise<void> {
  const hasAnon = state.exchanges.some(
    e =>
      e.actorPersona === ANONYMOUS_PERSONA &&
      e.method === WS_METHOD &&
      placedFor(plan.placement, e.seq, probe.seq) &&
      e.pathAndQuery === probe.pathAndQuery,
  )
  if (hasAnon) return
  if (plan.placement === 'before_probe') {
    core.onCounter?.('coding_prove.anon_control.pre_probe_missing')
    return
  }
  const planned = wsInputsByRound.get(state)?.get(probe.exchangeId)
  if (planned === undefined) {
    core.onCounter?.('coding_prove.anon_control_failed.ws_unplanned')
    return
  }
  const { persona: _persona, role: _role, headers, ...conversation } = planned
  const stripped = headers
    ? attestedAnonReplayHeaders(headers, undefined, AUTH_OR_BYPASS_HEADER_RE).headers
    : {}
  const input: CodingProveWsInput = {
    ...conversation,
    ...(Object.keys(stripped).length > 0 ? { headers: stripped } : {}),
    role: 'anon',
  }
  const scope = { targetOrigin: core.targetOrigin, allowedOrigins: core.allowedOrigins }
  const resolve = (t: string): string => replaceHandlesRaw(t, state.mints)
  const blank = (t: string): string => blankUnkeptSecrets(resolve(t), state, plan.keepSecrets) ?? ''
  core.onCounter?.('coding_prove.anon_control.ws_upgrade')
  try {
    const wsSend = boundWebsocketSendOf(core.ws)
    const { origin, pathAndQuery, headers: framing } = planProveWebsocket(input, scope, resolve)
    const req: BrokerWsRequest = {
      ...planProveWebsocket(input, scope, blank),
      origin,
      pathAndQuery,
      ...(framing ? { headers: framing } : {}),
    }
    const exchangeId = nextWsExchangeId(core, state)
    const quiesce = await wsQuiesceOf(core, state, origin)
    const sentOrder = nextHostTick(state)
    const res = await wsSend(null, req, quiesce, exchangeId)
    recordWebsocketExchange(
      core,
      state,
      ANONYMOUS_PERSONA,
      input,
      { exchangeId, req, res, sentOrder },
      new Set(),
    )
  } catch (err) {
    const transport = err instanceof ProveHttpTransportError || err instanceof ProveWsRequestError
    core.onCounter?.(`coding_prove.anon_control_failed.${transport ? 'transport' : 'error'}`)
  }
}

type BrokerWsRequest = Parameters<CodingProveWsSend>[1]

/**
 * A `kovo.ws` hop's origin quiesce admission (probe or its anonymous control): the round's shared
 * {@link roundHopQuiesceOf}, after an aborted round fails the hop closed.
 */
async function wsQuiesceOf(
  core: ProveHostCore,
  state: RoundState,
  origin: string,
): Promise<ProveHopQuiesce> {
  const signal = effectiveRoundSignal(state.signal)
  if (signal.aborted) {
    throw new ProveHttpTransportError(`round ${state.round} aborted`, 'round_aborted')
  }
  return roundHopQuiesceOf(core, state, origin, signal)
}

/** Host-stamped fact-log id header (the run transport's id of a `kovo.http` hop). */
const EXCHANGE_ID_HEADER = 'x-kovo-exchange-id'

/** Each round's `kovo.ws` ordinal (dropped with the round): the host-minted id of its next conversation. */
const wsOrdinalByRound = new WeakMap<RoundState, number>()

/** Each round's `kovo.ws` inputs by recorded exchange id (dropped with the round): the anonymous control's plan. */
const wsInputsByRound = new WeakMap<RoundState, Map<string, CodingProveWsInput>>()

function wsInputsOf(state: RoundState): Map<string, CodingProveWsInput> {
  const held = wsInputsByRound.get(state)
  if (held) return held
  const fresh = new Map<string, CodingProveWsInput>()
  wsInputsByRound.set(state, fresh)
  return fresh
}

/** The bound brokered WebSocket send; an `unavailable` port fails the call closed with its reason. */
function boundWebsocketSendOf(port: ProveHostCore['ws']): CodingProveWsSend {
  switch (port.kind) {
    case 'bound':
      return port.send
    case 'unavailable':
      throw new ProveWsRequestError(
        'unavailable',
        `kovo.ws: no brokered WebSocket port (${port.reason})`,
      )
    default:
      return assertNever(port, 'ProveWebsocketPort')
  }
}
