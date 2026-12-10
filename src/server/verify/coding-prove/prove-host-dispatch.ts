/**
 * Prove-host wire dispatch (`layer: verify`): one brokered `kovo.http` exchange (mint substitution on
 * egress, scope pinning, custody stamping, round recording), the mandatory anonymous control replay, and
 * brokered `kovo.ws` conversations.
 */
import type { RuntimeHttpResponse } from '../../core/ports/kovo-scan-runtime.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { attestedAnonReplayHeaders } from '../../boundary/transport/broker-request-send.ts'
import { AUTH_OR_BYPASS_HEADER_RE } from '../../proof-kernel/reflection.ts'
import { proveExchangeStamper } from './prove-exchange-custody.ts'
import { routeFamilyKeyOf } from './route-family-lock.ts'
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
} from './prove-ws-external.ts'
import {
  credentialFingerprintOf,
  dispatchPersonaOf,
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
  // Explore: a per-hop operation lease (read for safe verbs), keyed on the decoded request exactly like a `--prove`
  // round's lease on the same operation, yields to active proof write leases without serializing concurrent explore
  // reads; proof rounds already hold their script-wide lease.
  const hopLease = state.explore
    ? await core.rwLock.acquire(
        routeFamilyKeyOf(resolvedUrl.origin, {
          method,
          path: `${resolvedUrl.pathname}${resolvedUrl.search}`,
          headers: resolvedHeaders,
          ...(resolvedBody !== undefined ? { body: resolvedBody } : {}),
        }),
        isReplaySafeReadMethod(method) ? 'read' : 'write',
      )
    : undefined
  let res: RuntimeHttpResponse
  try {
    res = await core.sendFn(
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
    )
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err)
    throw new ProveHttpTransportError(msg, transportReasonCodeOf(err))
  } finally {
    hopLease?.()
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
  const resolve = (t: string): string => replaceHandlesRaw(t, state.mints)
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
    res = await wsSend(req.persona ?? null, req)
  } catch (err) {
    // Broker refusals (scope, admission, tarpit circuit) are catchable script errors with a structured code.
    const msg = err instanceof Error ? err.message : String(err)
    throw new ProveHttpTransportError(`kovo.ws: ${msg}`, `ws_${transportReasonCodeOf(err)}`)
  }
  recordWebsocketExchange(core, state, persona, input, req, res)
  return projectProveWebsocket(res, t => scrubMintedSecretsFromBody(t, state))
}

/** Record a `kovo.ws` conversation as a round exchange (`method: 'WS'`, upgrade status, frames, role tag). */
function recordWebsocketExchange(
  core: ProveHostCore,
  state: RoundState,
  persona: string,
  input: CodingProveWsInput,
  req: Parameters<CodingProveWsSend>[1],
  res: Awaited<ReturnType<CodingProveWsSend>>,
): void {
  const frames = (dir: 'sent' | 'received') =>
    (res.frames ?? []).filter(f => f.direction === dir).map(f => f.data)
  const [sentFrames, receivedFrames] = [frames('sent'), frames('received')]
  const [sent, received] = [sentFrames.join('\n'), receivedFrames.join('\n')]
  const seq = ++state.seq
  const pInfo = personaInfoOf(core, persona)
  const url = new URL(req.pathAndQuery, req.origin)
  // The upgrade response is target-authored: its `x-kovo-exchange-id` is never a host fact-log id (SL4-04), so the
  // id is always host-minted and the header is dropped from the recorded view.
  const { [EXCHANGE_ID_HEADER]: _targetExchangeId, ...upgradeHeaders } = res.upgradeHeaders ?? {}
  state.exchanges.push({
    exchangeId: `${core.runId}:r${state.round}:ws${seq}`,
    seq,
    origin: req.origin,
    method: 'WS',
    path: url.pathname,
    pathAndQuery: req.pathAndQuery,
    query: queryRecordOf(url),
    rawRequestUrl: input.url,
    rawRequestHeaders: {},
    rawRequestBody: sent || undefined,
    requestHeaders: {},
    requestBody: sent || undefined,
    requestJson: framesJsonOf(sentFrames),
    status: res.upgradeStatus ?? 0,
    responseHeaders: upgradeHeaders,
    responseBody: received,
    responseJson: framesJsonOf(receivedFrames),
    actorPersona: persona,
    actorTenant: pInfo.tenant,
    actorRole: pInfo.role,
    credentialFingerprint: credentialFingerprintOf(core, persona),
    ...(input.role ? { roleTag: input.role } : {}),
    usedHandles: [],
  })
}

/** Host-stamped fact-log id header; on a WS upgrade response it is target-authored and dropped. */
const EXCHANGE_ID_HEADER = 'x-kovo-exchange-id'

/**
 * Per-frame JSON of one direction: a lone frame -> its JSON value, several -> the array of per-frame values
 * (frames are separate messages, never one newline-joined document). Any non-JSON frame -> `undefined`.
 */
function framesJsonOf(texts: readonly string[]): unknown {
  if (texts.length <= 1) return tryParseJson(texts[0])
  const parsed = texts.map(text => tryParseJson(text))
  return parsed.includes(undefined) ? undefined : parsed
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
