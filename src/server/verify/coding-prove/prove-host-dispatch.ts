/**
 * Prove-host wire dispatch (`layer: verify`): one brokered `kovo.http` exchange (mint substitution on
 * egress, scope pinning, custody stamping, round recording), the mandatory anonymous control replay (an anonymous
 * WebSocket upgrade for a `kovo.ws` probe), and brokered `kovo.ws` conversations.
 */
import { setTimeout as delay } from 'node:timers/promises'
import type { RuntimeHttpResponse } from '../../core/ports/kovo-scan-runtime.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { encodeWsFramesJson, joinWsFrameTexts } from '../../protocol/operation-ir.ts'
import { attestedAnonReplayHeaders } from '../../boundary/transport/broker-request-send.ts'
import { brokerThrottleOf } from '../../boundary/transport/broker-types.ts'
import { TARGET_LOAD_POLICY_DEFAULTS } from '../../target-load-policy.ts'
import { AUTH_OR_BYPASS_HEADER_RE } from '../../proof-kernel/reflection.ts'
import { proveExchangeStamper } from './prove-exchange-custody.ts'
import { ANONYMOUS_PERSONA } from './persona-aliases.ts'
import { attributeCanaryMints, proveOperationKeyOf } from './prove-tenant-choreography.ts'
import { effectiveRoundSignal } from './prove-round-lifecycle.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import { ProveHttpTransportError, transportReasonCodeOf } from './prove-transport-error.ts'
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
} from './prove-wire-body.ts'
import {
  normalizeProveWsCall,
  planProveWebsocket,
  ProveWsRequestError,
  projectProveWebsocket,
  type CodingProveWsInput,
  type CodingProveWsOutcome,
  type CodingProveWsSend,
  type ProveWsQuiesce,
} from './prove-ws-external.ts'
import {
  credentialFingerprintOf,
  dispatchPersonaOf,
  personaInfoOf,
  roundQuiesceLeaseOf,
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
 * deadline — still holding its `EXCLUSIVE_PROVE` lease — then re-admits with a fresh custody stamp. A round whose
 * deadline lapses mid-wait surfaces the typed `BROKER_THROTTLED` fact, never an untyped `transport_error`.
 */
async function sendThroughThrottle<T>(
  core: ProveHostCore,
  signal: AbortSignal,
  send: () => Promise<T>,
): Promise<T> {
  for (;;) {
    try {
      return await send()
    } catch (err) {
      const throttle = brokerThrottleOf(err)
      if (throttle === null) throw err
      core.onCounter?.('coding_prove.broker_throttled_wait')
      const waitMs =
        throttle.retryAfterMs > 0
          ? throttle.retryAfterMs
          : TARGET_LOAD_POLICY_DEFAULTS.circuitBackoffBaseMs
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
  let res: RuntimeHttpResponse
  try {
    // A proof hop rides its round's exclusive origin quiesce lease (acquired on the round's first hop there); an
    // explore hop carries none, so the transport admits it on its own per-hop barrier lease (yielding to proof holds).
    const leaseToken = state.explore
      ? null
      : await roundQuiesceLeaseOf(core, state.session, resolvedUrl.origin, signal)
    res = await sendThroughThrottle(core, signal, () =>
      core.sendFn(
        persona,
        {
          method,
          url: resolvedHref,
          headers: resolvedHeaders,
          ...(resolvedWireBody ?? {}),
          ...(!wireBody && resolvedBody !== undefined ? { body: resolvedBody } : {}),
          ...(rawReq.skipOrigin !== undefined ? { skipOrigin: rawReq.skipOrigin } : {}),
          ...(followRedirects ? { followRedirects } : {}),
          session: state.session,
          ...(leaseToken !== null ? { leaseToken } : {}),
        },
        signal,
        // Explore rounds carry zero custody: no stamp is ever minted on the process host oracle.
        state.explore
          ? undefined
          : proveExchangeStamper(
              core.mintOracle,
              custodyMintsOf(state, usedHandles),
              resolvedWireBody?.multipartParts,
            ),
      ),
    )
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err)
    throw new ProveHttpTransportError(msg, transportReasonCodeOf(err))
  }

  // 204 / HEAD / header-less transports: never let an absent body or header map crash the round.
  const resHeaders: Readonly<Record<string, string>> = res.headers ?? {}
  const resBody = typeof res.body === 'string' ? res.body : ''
  const seq = ++state.seq
  const exchangeId = resHeaders[EXCHANGE_ID_HEADER] ?? `${core.runId}:r${state.round}:x${seq}`
  const pInfo = personaInfoOf(core, persona)
  const credFp = credentialFingerprintOf(core, persona)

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
    method,
    path: resolvedUrl.pathname,
    pathAndQuery: `${resolvedUrl.pathname}${resolvedUrl.search}`,
    query: queryRecordOf(resolvedUrl),
    rawRequestUrl: rawReq.url,
    rawRequestHeaders: rawHeaders,
    rawRequestBody: rawBody,
    requestHeaders: resolvedHeaders,
    requestBody: resolvedBody,
    requestJson: tryParseJson(resolvedBody),
    status: res.status,
    responseHeaders: resHeaders,
    responseBody: resBody,
    responseJson: parseStructuredProveResponse(resBody, resHeaders),
    actorPersona: persona,
    actorTenant: pInfo.tenant,
    actorRole: pInfo.role,
    credentialFingerprint: credFp,
    ...(rawReq.role ? { roleTag: rawReq.role } : {}),
    usedHandles: [...usedHandles],
  }
  rememberProveWireBody(recorded, resolvedWireBody)
  state.exchanges.push(recorded)
  return recorded
}

export async function ensureAnonControl(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedRoundExchange,
  methodOverride?: string,
  afterProbe = false,
  keepSecret?: string,
): Promise<void> {
  // A `kovo.ws` probe's control is an anonymous WebSocket upgrade of its own plan, never an HTTP request.
  if (probe.method === WS_METHOD)
    return ensureWsAnonControl(core, state, probe, afterProbe, keepSecret)
  const targetMethod = (methodOverride ?? probe.method).toUpperCase()
  // Multiplexed endpoints (GraphQL, tRPC, Server Actions) share one URL: only an anon call of the probe's own
  // canonical operation counts, so an earlier anonymous login on `POST /graphql` never suppresses the control.
  const targetOp = proveOperationKeyOf({ ...probe, method: targetMethod })
  // Read-mode tenancy judges only a post-probe same-object anon replay: a script's earlier anon call never counts.
  const hasSameOpAnon = state.exchanges.some(
    e =>
      e.actorPersona === 'anonymous' &&
      (!afterProbe || e.seq > probe.seq) &&
      e.method === targetMethod &&
      e.pathAndQuery === probe.pathAndQuery &&
      proveOperationKeyOf(e) === targetOp,
  )
  if (hasSameOpAnon) return
  // Protocol-faithful control: the probe's headers minus credentials (static auth/bypass names, broker-attested
  // injected names, persona-credential-bearing values) and its body envelope with every host-minted secret blanked
  // (except `keepSecret`: the probe's own attacker mutation canary, which non-REST same-object controls need
  // byte-identical), so any framework's framing / legitimacy checks still pass on a public endpoint.
  const fact = evidenceFactLog(core.evidence)?.getExchange(probe.exchangeId)
  const replay = attestedAnonReplayHeaders(probe.requestHeaders, fact, AUTH_OR_BYPASS_HEADER_RE)
  const { headers, attested } = replay
  core.onCounter?.(`coding_prove.anon_control.${attested ? 'attested' : 'unattested'}_replay`)
  const body = isReplaySafeReadMethod(targetMethod)
    ? undefined
    : blankMintedSecrets(probe.requestBody, state, keepSecret)
  try {
    await dispatchExchange(core, state, 'anonymous', {
      method: targetMethod,
      url: `${probe.origin}${probe.pathAndQuery}`,
      headers,
      ...(body !== undefined ? { body } : {}),
      role: 'anon',
    })
  } catch (err) {
    // Settlement still judges the missing control; the dropped wire write is counted, never silent.
    const kind = err instanceof ProveHttpTransportError ? 'transport' : 'error'
    core.onCounter?.(`coding_prove.anon_control_failed.${kind}`)
  }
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
  try {
    const quiesce = await wsQuiesceOf(core, state, req.origin)
    res = await wsSend(req.persona ?? null, req, quiesce)
  } catch (err) {
    // Broker refusals (scope, admission, tarpit circuit) are catchable script errors with a structured code.
    const msg = err instanceof Error ? err.message : String(err)
    throw new ProveHttpTransportError(`kovo.ws: ${msg}`, `ws_${transportReasonCodeOf(err)}`)
  }
  const recorded = recordWebsocketExchange(core, state, persona, input, req, res, usedHandles)
  wsInputsOf(state).set(recorded.exchangeId, { ...input, persona })
  return projectProveWebsocket(res, t => scrubMintedSecretsFromBody(t, state))
}

/**
 * Record a `kovo.ws` conversation as a round exchange (`method: 'WS'`, upgrade status, frames, role tag) carrying the
 * handles its outbound pieces substituted; a canary it carried is owner-attributed exactly like a `kovo.http` write.
 * Bodies are the joined frame texts; `requestJson` / `responseJson` carry the frame boundaries (`encodeWsFramesJson`).
 */
function recordWebsocketExchange(
  core: ProveHostCore,
  state: RoundState,
  persona: string,
  input: CodingProveWsInput,
  req: Parameters<CodingProveWsSend>[1],
  res: Awaited<ReturnType<CodingProveWsSend>>,
  usedHandles: ReadonlySet<string>,
): RecordedRoundExchange {
  const frames = (dir: 'sent' | 'received') =>
    (res.frames ?? []).filter(f => f.direction === dir).map(f => f.data)
  const [sentFrames, receivedFrames] = [frames('sent'), frames('received')]
  const [sent, received] = [joinWsFrameTexts(sentFrames), joinWsFrameTexts(receivedFrames)]
  const seq = ++state.seq
  const pInfo = personaInfoOf(core, persona)
  const url = new URL(req.pathAndQuery, req.origin)
  const exchangeId = `${core.runId}:r${state.round}:ws${seq}`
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
  const { [EXCHANGE_ID_HEADER]: _targetExchangeId, ...upgradeHeaders } = res.upgradeHeaders ?? {}
  const recorded: RecordedRoundExchange = {
    exchangeId,
    seq,
    origin: req.origin,
    method: WS_METHOD,
    path: url.pathname,
    pathAndQuery: req.pathAndQuery,
    query: queryRecordOf(url),
    rawRequestUrl: input.url,
    rawRequestHeaders: {},
    rawRequestBody: sent || undefined,
    requestHeaders: {},
    requestBody: sent || undefined,
    requestJson: encodeWsFramesJson(sentFrames),
    status,
    responseHeaders: upgradeHeaders,
    responseBody: received,
    responseJson: encodeWsFramesJson(receivedFrames),
    actorPersona: persona,
    actorTenant: pInfo.tenant,
    actorRole: pInfo.role,
    credentialFingerprint: credentialFingerprintOf(core, persona),
    ...(input.role ? { roleTag: input.role } : {}),
    usedHandles: [...usedHandles],
  }
  state.exchanges.push(recorded)
  return recorded
}

/**
 * The anonymous control of a `kovo.ws` probe (`kovo.http` control parity): the probe's own conversation re-planned
 * without persona, its URL and framing headers byte-identical (credential / bypass header names stripped), every
 * host-minted secret blanked from its frames (except `keepSecret`, the probe's own mutation canary), upgraded via
 * `wsSend(null, ...)` and recorded as an `anon` WS exchange. A failed upgrade is counted, never silent; settlement
 * still judges the missing control.
 */
async function ensureWsAnonControl(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedRoundExchange,
  afterProbe: boolean,
  keepSecret: string | undefined,
): Promise<void> {
  const hasAnon = state.exchanges.some(
    e =>
      e.actorPersona === ANONYMOUS_PERSONA &&
      e.method === WS_METHOD &&
      (!afterProbe || e.seq > probe.seq) &&
      e.pathAndQuery === probe.pathAndQuery,
  )
  if (hasAnon) return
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
  const blank = (t: string): string => blankMintedSecrets(resolve(t), state, keepSecret) ?? ''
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
    const res = await wsSend(null, req, await wsQuiesceOf(core, state, origin))
    recordWebsocketExchange(core, state, ANONYMOUS_PERSONA, input, req, res, new Set())
  } catch (err) {
    const transport = err instanceof ProveHttpTransportError || err instanceof ProveWsRequestError
    core.onCounter?.(`coding_prove.anon_control_failed.${transport ? 'transport' : 'error'}`)
  }
}

type BrokerWsRequest = Parameters<CodingProveWsSend>[1]

/**
 * A `kovo.ws` hop's origin quiesce admission, exactly as `kovo.http`: a proof hop (probe or its anonymous control) rides
 * the round's exclusive lease on the conversation origin (acquired on the round's first hop there), so a mixed HTTP+WS
 * round never waits on its own hold; an explore hop (or an unbound quiesce port, counted) enters on a broker hop lease.
 */
async function wsQuiesceOf(
  core: ProveHostCore,
  state: RoundState,
  origin: string,
): Promise<ProveWsQuiesce> {
  const signal = effectiveRoundSignal(state.signal)
  if (signal.aborted) {
    throw new ProveHttpTransportError(`round ${state.round} aborted`, 'round_aborted')
  }
  if (state.explore) return { kind: 'hop_lease' }
  const leaseToken = await roundQuiesceLeaseOf(core, state.session, origin, signal)
  return leaseToken === null ? { kind: 'hop_lease' } : { kind: 'round_lease', leaseToken }
}

/** Recorded-exchange method of a `kovo.ws` conversation. */
const WS_METHOD = 'WS'

/** Host-stamped fact-log id header; on a WS upgrade response it is target-authored and dropped. */
const EXCHANGE_ID_HEADER = 'x-kovo-exchange-id'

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
