/**
 * Prove-host wire dispatch (`layer: verify`): one brokered `kovo.http` exchange (mint substitution on
 * egress, scope pinning, custody stamping, round recording, host pre-probe causal arms via `runPreProbeSpine` on a
 * `kovo.diff` probe phase's first hop) and
 * the mandatory anonymous control replay (a `kovo.ws` probe's stream controls: `prove-stream-controls.ts`).
 */
import { EXCHANGE_ID_HEADER } from '../../boundary/egress/gateway-headers.ts'
import type {
  RuntimeHttpResponse,
  RuntimeRouteStamp,
} from '../../core/ports/kovo-scan-runtime-http.ts'
import { OWNER_SENDER, type FactorSender } from '../../boundary/auth/factor-custody.ts'
import { err, isErr, isOk, ok, type Result, unwrapOrThrow } from '../../core/fx/result.ts'
import { asRawCallerHeaders } from '../../core/http/header-planes.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { hopJarLineageOf } from '../../boundary/transport/broker-response-custody.ts'
import { sendWithOriginDownResend } from './choreography/spine.ts'
import {
  closeCredentialFreeRedirect,
  type AnonControlLane,
  runIsolatedAnonControl,
  withoutForeignAntiForgery,
} from './choreography/anon-control.ts'
import { classifyTargetLoadStatus } from '../../target-load-policy.ts'
import { chainAblationStamper, proveExchangeStamper } from './prove-exchange-custody.ts'
import { resolveProveWire, sendChainDecoyFirst } from './prove-chain-ablation.ts'
import { PERSONA_RIDE, type HopRide, type JarAccountCustody } from './prove-auth-jar-account.ts'
import { ANONYMOUS_PERSONA } from './persona-aliases.ts'
import { anonTargetRoutingHeaders } from './prove-anon-replay-headers.ts'
import { effectiveRoundSignal } from './prove-round-lifecycle.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import { committedHostHopOf } from './prove-host-hop.ts'
import { nextHostTick } from './prove-host-order.ts'
import { wireRouteOf } from './prove-wire-diff.ts'
import { WS_EXCHANGE_METHOD as WS_METHOD } from '../../core/http/request-method.ts'
import { uncoveredNote } from '../../core/scope/uncovered-origins.ts'
import { ensureStreamAnonControls } from './prove-stream-controls.ts'
import {
  noAnswer,
  type NoAnswer,
  noAnswerError,
  proveSendFailureOf,
} from './prove-transport-error.ts'
import {
  asMisuse,
  parseStructuredProveResponse,
  ProveSandboxApiMisuseError,
  tryParseJson,
  type ProveHttpRequest,
} from './prove-sandbox-api.ts'
import { NO_REALM_HANDLES, snapshotRealmInput } from './prove-realm-snapshot.ts'
import {
  carriesFactorLabel,
  factorHandlesOf,
  roundSecretCustodyOf,
} from './prove-secret-placeholders.ts'
import {
  JAR_VAULT_SECRET_SUBSTITUTED_COUNTER,
  maskHopVaultEcho,
  NO_HOP_VAULT_SECRETS,
  prepareHopSecrets,
  type HopSecretPlane,
  type HopWireForm,
} from './prove-hop-vault-secrets.ts'
import { jarBearerHeaders, NO_JAR_BEARER, readJarBearerAnswer } from './prove-auth-jar-bearer.ts'
import { httpMisuse, refuseCredentialPlaceholders } from './prove-hop-placeholder-guard.ts'
import { rideAutoReauth } from './prove-carrier-projection.ts'
import {
  harmlessJsonText,
  harmlessRequestOf,
  harmlessText,
} from './prove-browser-exec-sibling-pass.ts'
import { queryRecordOf } from './prove-exchange-views.ts'
import { hopCarriersOf, wirePlanesOf } from './prove-hop-carriers.ts'
import {
  proveWireBodyHandleCarrier,
  proveWireBodyOf,
  proveWireBodyTranscript,
} from './prove-recorded-wire-body.ts'
import {
  roundHopQuiesceOf,
  yieldRoundSubspanHold,
  type ProveHopQuiesce,
} from './prove-round-quiesce.ts'
import { roundHoldOn } from './prove-round-origin-lease.ts'
import { hopPlantOf } from './prove-quiet-window.ts'
import { hopMintHandlesOf } from './prove-hop-mint-handles.ts'
import { sendThroughThrottle } from './prove-hop-throttle.ts'
import {
  dispatchPersonaOf,
  exchangeCredentialFingerprintOf,
  nonceRecipientOf,
  personaInfoOf,
  type ProveHostCore,
} from './prove-host-core.ts'
import {
  recordNonceRelease,
  settleNonceReleases,
  type NonceRecipient,
  type NonceRelease,
} from './prove-handle-subst.ts'
import { brokerHopPreWindow, sealDbBracketsOnArrival } from './prove-host-dispatch-db.ts'
import { openPostReadBracket, type PostReadBracket } from './prove-post-read-bracket.ts'
import type { PreparedExchange, SentExchange } from './prove-prepared-exchange.ts'
import { commitRoundExchange } from './prove-round-exchange-ledger.ts'
import { claimDiffProbeHop } from './prove-diff.ts'
import type { PreProbeLanes } from './choreography/pre-probe-spine.ts'
import {
  ANY_ANON_CONTROL,
  type AnonControlPlan,
  type ArmDispatch,
  type CausalArm,
} from './choreography/control-arm-builders.ts'
import {
  captureRenderSweepTwinsBeforeWrite,
  roundRenderSweepOf,
} from './prove-browser-exec-settlement.ts'
import {
  roundEphemeralJarSessionKey,
  type RoundEphemeralJarClass,
} from '../../boundary/transport/broker-jar-csrf-preflight.ts'
import {
  acquireSurfaceCsrfPreWindow,
  anonControlJarOf,
} from './choreography/csrf-surface-custody.ts'
import {
  custodyMintsOf,
  hopVaultAtomOf,
  type RoundState,
  temporalSubsetBaselineOf,
} from './prove-round-state.ts'
import { execMintsWireOf } from './prove-exec-mints.ts'
import {
  hopRetryAfterPolicyOf,
  rateLimitHopSessionOf,
  retryAfterWireOf,
} from './prove-rate-limit-probe.ts'
import {
  forkDialWireOf,
  hopCustodyOf,
  hopDialOf,
  ROUND_DIAL,
  recordForkScope,
  type HopDial,
  type HopDialSource,
} from './prove-fork-universe.ts'
import { assertNoLivePrincipalWrite } from './prove-live-principal-seal.ts'
import { assertPasswordCanaryOnFork } from './prove-host-mints-nonauthz.ts'
import { activeDialOf, UNREAD_FORK_SESSION } from './prove-fork-round-ledger.ts'
import { sessionFieldsOf, voidSessionGaps } from './prove-session-gap.ts'
import { atUnspentFactorStep } from './prove-step-up-factor-mint.ts'

/** One host send of `rawReq` as `requestedPersona`, `pins` laid over the prepared hop: its exchange, or no answer. */
export async function sendExchange(
  core: ProveHostCore,
  state: RoundState,
  requestedPersona: string,
  rawReq: ProveHttpRequest,
  pins: Partial<PreparedExchange> = {},
): Promise<Result<RecordedRoundExchange, NoAnswer>> {
  const prepared = await preparePersonaHop(core, state, requestedPersona, rawReq, false)
  if (isErr(prepared)) return prepared
  return sendPreparedHop(core, state, { ...prepared.value, ...pins })
}

/** A script's `fetch()`, or a settlement leg: no answer rejects, and ends the settlement unjudged. */
export async function dispatchExchange(
  core: ProveHostCore,
  state: RoundState,
  requestedPersona: string,
  rawReq: ProveHttpRequest,
  followRedirects = false,
): Promise<RecordedRoundExchange> {
  const prepared = await prepareExchange(core, state, requestedPersona, rawReq, followRedirects)
  return dispatchPreparedExchange(core, state, prepared)
}

/** {@link dispatchExchange} of a hop already prepared. */
export const dispatchPreparedExchange = async (
  ...args: Parameters<typeof sendPreparedHop>
): Promise<RecordedRoundExchange> => unwrapOrThrow(await sendPreparedHop(...args), noAnswerError)

/** The wire + record legs of one prepared hop under its round's quiesce admission (`kovo.http`). */
async function sendPreparedHop(
  core: ProveHostCore,
  state: RoundState,
  prepared: PreparedExchange,
): Promise<Result<RecordedRoundExchange, NoAnswer>> {
  let sent: SentExchange
  let postRead: PostReadBracket
  try {
    // A proof hop rides its round's exclusive origin quiesce lease (acquired on the round's first hop there); an
    // explore hop carries none, so the transport admits it on its own per-hop barrier lease (yielding to proof holds).
    let admission = await roundHopQuiesceOf(
      core,
      state,
      prepared.resolvedUrl.origin,
      prepared.signal,
      prepared.plant,
      prepared.dial,
    )
    // A chain value hop's ablation decoy is answered strictly before the real request reaches the transport. The real
    // hop rides the decoy's LIVE admission: a throttled decoy may have yielded the round's hold and re-resolved it.
    const authenticated = personaInfoOf(core, prepared.persona).authenticated
    await sendChainDecoyFirst(
      state,
      core.targetOrigin,
      { ...prepared, authenticated },
      async d => {
        // P5C: the decoy rides its hop's own dial; a forked twin's wire takes no extra hop.
        if (prepared.dial.kind === 'fork' && prepared.dial.role !== 'probe')
          return err({ kind: 'declined', reason: 'fork_scope_unsupported' })
        // The hop's own `secrets` and `jarBearer` ride along: a decoy refused for its sign-in proves nothing.
        const decoy: PreparedExchange = { ...prepared, ...d, wireArm: 'chain_ablation_decoy' }
        const decoySent = await sendAdmittedExchange(core, state, decoy, admission).then(
          ok,
          (cause: unknown) => err(proveSendFailureOf(cause, 'http')),
        )
        if (isErr(decoySent)) return decoySent
        admission = decoySent.value.admission
        const ledger: PreparedExchange = { ...decoy, persona: d.ledgerActor }
        return recordPreparedExchange(core, state, ledger, decoySent.value.sent)
      },
      (name, delta) => core.onCounter?.(name, delta),
    )
    postRead = await openPostReadBracket(core, state, prepared)
    sent = await sendPreparedExchange(core, state, prepared, admission)
  } catch (cause) {
    return err(proveSendFailureOf(cause, 'http'))
  }
  const { ride } = prepared
  const persona =
    ride.kind === 'jar'
      ? ride.account.recordedAs(
          state,
          { ...prepared, ...recordedTargetOf(prepared.resolvedUrl) },
          sent.res,
        )
      : prepared.persona
  const recorded = recordPreparedExchange(core, state, { ...prepared, persona }, sent)
  if (isErr(recorded)) return recorded
  await sealDbBracketsOnArrival(core, state, prepared, recorded.value, postRead)
  const subset = temporalSubsetBaselineOf(state, prepared, recorded.value)
  const baseline = subset === null ? recorded : await sendPreparedHop(core, state, subset)
  return isErr(baseline) ? baseline : recorded
}

/** {@link preparePersonaHop} for a caller that rejects without an answer ({@link dispatchExchange}). */
export const prepareExchange = async (
  ...args: Parameters<typeof preparePersonaHop>
): Promise<PreparedExchange> => unwrapOrThrow(await preparePersonaHop(...args), noAnswerError)

/**
 * Everything a hop does before the wire: persona / scope / redirect checks fail closed here, mint handles resolve, and
 * a due pre-probe anonymous control is sent. `kovo.sync` prepares EVERY arm before it releases any of them. The hop
 * runs on the host queue (outside the realm watchdog): `scriptReq` is read only as a script-free host snapshot.
 */
function preparePersonaHop(
  core: ProveHostCore,
  state: RoundState,
  requestedPersona: string,
  scriptReq: ProveHttpRequest,
  followRedirects: boolean,
): Promise<Result<PreparedExchange, NoAnswer>> {
  // An anonymous script hop may be the owner's own sign-in, so it counts as the owner's.
  const plane = (persona: string): HopSecretPlane =>
    factorsOnlyPlaneOf(
      state,
      personaInfoOf(core, persona).authenticated ? { kind: 'persona', persona } : OWNER_SENDER,
    )
  return prepareHop(
    ...([core, state, requestedPersona, scriptReq, followRedirects, plane, ROUND_DIAL] as const),
    persona => nonceRecipientOf(core, persona),
  )
}

/** A raw hop's secret plane: `stepUpFactor` handles of its round resolve, every other placeholder refuses it. */
const factorsOnlyPlaneOf = (state: RoundState, sender: FactorSender): HopSecretPlane => ({
  kind: 'factors_only',
  sender,
  custody: roundSecretCustodyOf(state),
})

/**
 * A `kovo.jar()` hop (`anonymous` on the wire, on the jar's own session key): {@link prepareExchange} whose `user.secret`
 * placeholders resolve to the wire from the registries of the round that owns the jar (`owner`). The jar may be signed in
 * as anyone, so its hops hand plaintext to jar `jarId`, never to the anonymous persona.
 */
export async function prepareJarExchange(
  core: ProveHostCore,
  state: RoundState,
  owner: RoundState,
  jarId: string,
  account: JarAccountCustody,
  scriptReq: ProveHttpRequest,
): Promise<PreparedExchange> {
  const plane = (): HopSecretPlane => ({
    kind: 'substitute_vault',
    custody: roundSecretCustodyOf(owner),
  })
  const jar = (): NonceRecipient => ({ kind: 'jar', jarId })
  // An `afterEach` cleanup runs in a sub-round of its own, which owns no persona.
  const persona = state === owner ? account.persona() : ANONYMOUS_PERSONA
  const ride: HopRide = { kind: 'jar', account }
  const args = [core, state, persona, scriptReq, false, plane, ROUND_DIAL, jar, ride] as const
  return unwrapOrThrow(await prepareHop(...args), noAnswerError)
}

async function prepareHop(
  core: ProveHostCore,
  state: RoundState,
  requestedPersona: string,
  scriptReq: ProveHttpRequest,
  followRedirects: boolean,
  secretPlaneOf: (persona: string) => HopSecretPlane,
  dialSource: HopDialSource,
  recipientOf: (persona: string) => NonceRecipient,
  ride: HopRide = PERSONA_RIDE,
): Promise<Result<PreparedExchange, NoAnswer>> {
  const rawReq = harmlessRequestOf(
    state,
    snapshotRealmInput(scriptReq, 'req', NO_REALM_HANDLES, httpMisuse) as ProveHttpRequest,
  )
  if (followRedirects && !state.explore) {
    throw new ProveSandboxApiMisuseError(
      "user.fetch: redirect: 'follow' is explore-only; a proof exchange pairs one request with its own response",
      "user.fetch(url, { method }) // follow a redirect with a second user.fetch of its 'location'",
    )
  }
  const persona = dispatchPersonaOf(core, state, requestedPersona, 'round_dial')
  const secretPlane = secretPlaneOf(persona)
  const signal = effectiveRoundSignal(state.signal)
  if (signal.aborted)
    return err(noAnswer(`round ${state.round} aborted: ${String(signal.reason)}`, 'round_aborted'))
  const method = (rawReq.method ?? 'GET').toUpperCase()
  const headerFields = new Map<string, string>()
  for (const [k, v] of Object.entries(rawReq.headers ?? {}))
    headerFields.set(k, harmlessText(state, String(v)))
  // An unauthenticated or jar hop rides no vault frame: it carries the target-wide routing selector every persona's frame sends.
  if (ride.kind === 'jar' || !personaInfoOf(core, persona).authenticated)
    for (const [k, v] of anonTargetRoutingHeaders(core.personaMap.values(), headerFields.keys()))
      headerFields.set(k, v)
  const wireBody = proveWireBodyOf(rawReq)
  let rawBody = wireBody ? proveWireBodyTranscript(wireBody) : rawReq.body
  if (rawBody === undefined && rawReq.json !== undefined) {
    rawBody = harmlessJsonText(state, JSON.stringify(rawReq.json))
    const hasContentType = [...headerFields.keys()].some(k => k.toLowerCase() === 'content-type')
    if (!hasContentType) headerFields.set('content-type', 'application/json')
  }
  const rawHeaders = Object.fromEntries(headerFields)

  // Fail closed with zero hops: a `user.secret` / `kovo.users.disposable()` placeholder never rides a raw hop as text
  // (a `kovo.jar()` hop substitutes its vault placeholders below, after mint resolution).
  const carriers = hopCarriersOf(rawReq.url, rawHeaders, rawBody, wireBody)
  refuseCredentialPlaceholders(core, state, secretPlane, carriers)
  if (carriesFactorLabel(secretPlane.custody, carriers))
    throw httpMisuse('a recorded stepUpFactor label is no code; send the kovo.mint handle itself')
  const headers = asRawCallerHeaders(rawHeaders)
  const raw = { method, url: rawReq.url, headers, wireBody, body: rawBody }
  const factors = factorHandlesOf(secretPlane.custody)
  const { urlHandles, usedHandles } = hopMintHandlesOf(state.mints, factors, raw, core.onCounter)
  // A binary body's handle substitution refuses with its own reason (`binary_substitution_length_mismatch`).
  const wire = asMisuse(() =>
    resolveProveWire(core.targetOrigin, state.mints, recipientOf(persona), raw),
  )
  if (isErr(wire)) return wire
  const resolved = wire.value
  const { resolvedHref, resolvedUrl, resolvedHeaders, resolvedBody } = resolved
  // Again on the resolved carriers: a mint's plaintext can complete a credential placeholder the raw text only held in
  // parts, and the factor substitution below reads the same registry.
  refuseCredentialPlaceholders(
    core,
    state,
    secretPlane,
    hopCarriersOf(resolvedHref, resolvedHeaders, resolvedBody, resolved.resolvedWireBody),
  )
  if (!core.allowedOrigins.has(resolvedUrl.origin))
    return err(
      noAnswer(
        `origin "${resolvedUrl.origin}" is outside allowedOrigins${uncoveredNote(resolvedUrl.origin, core.uncoveredOrigins)}`,
        'off_scope_origin',
      ),
    )
  // The hop's universe, captured now: an auto-forked explore round checks its fork out on its first canonical hop; a
  // hop the fork does not serve re-checks its persona on the shared recon lane (`canonical_only`).
  const dial = await hopDialOf(core, state, resolvedUrl.origin, dialSource)
  if (state.explore && dial.kind === 'canonical')
    dispatchPersonaOf(core, state, persona, 'canonical_only')
  await assertNoLivePrincipalWrite(core, state, { dial, method, url: resolvedUrl })
  assertPasswordCanaryOnFork(state, usedHandles, dial)
  // Every host pre-hop leg below (pre-probe / control-first arms, CSRF warm-up, render twins) reads the placeholder
  // form: a replay of a vault value refuses fail closed (zero hops), never re-sends or records the plaintext.
  // A `stepUpFactor` handle resolves on each leg instead, to the code valid when that leg is sent.
  const carriesFactor = [...usedHandles].some(h => factors.has(h))
  // The chain's ablation decoy would spend the one-time code first: a refused factor would pass for a refused value.
  if (carriesFactor && [...usedHandles].some(h => state.mints.get(h)?.kind === 'chainValue'))
    throw httpMisuse('a hop cannot carry both a stepUpFactor handle and a kovo.bindFromHop value')
  const check = () =>
    prepareHopSecrets(secretPlane, {
      ...{ resolvedHref, origin: resolvedUrl.origin, resolvedHeaders, resolvedBody },
      // Text part values sit in the transcript, file and binary bytes in the handle carrier.
      wireBodyCarrier: wireBody
        ? `${rawBody ?? ''}\n${proveWireBodyHandleCarrier(wireBody)}`
        : undefined,
    })
  // Nothing is drawn yet: every refusal, and the wait for an unspent factor step, comes before the hop's pre-probe arms
  // and its DB pre-window.
  const { origin } = resolvedUrl
  const secrets = await atUnspentFactorStep(core, state, signal, check, wait => {
    const lease = roundHoldOn(core, state.session, origin, dial)?.settled
    if (typeof lease === 'string') yieldRoundSubspanHold(core, state.session, origin, lease, dial)
    return wait()
  })
  if (secretPlane.kind === 'substitute_vault' && secrets.kind === 'carried')
    core.onCounter?.(JAR_VAULT_SECRET_SUBSTITUTED_COUNTER)
  // A `kovo.diff` probe phase's claimed hop is the round's probe hop (a script request carries no `role`; only a host
  // arm send carries its host-owned tag), so the host arms its pre-probe negative controls on it.
  const role = rawReq.role ?? (claimDiffProbeHop(method) ? 'probe' : undefined)
  const hop = { persona, role, method, resolvedHref, resolvedUrl, resolvedHeaders }
  const { query } = recordedTargetOf(resolvedUrl)
  const { resolvedWireBody } = resolved
  const pre = { ...hop, query, resolvedBody, resolvedWireBody, usedHandles }
  // C105 W0: the round's anonymous control jar is warmed before the round's first window opens on the origin.
  await acquireSurfaceCsrfPreWindow(core, state, { ...hop, dial })
  // Every pre-probe anonymous arm rides the round's isolated `control` jar (never the round jar: its replay would
  // present only the prober's foreign anti-forgery plane, whose token refusal is no anonymous denial), inside a bound
  // lab DB's bracket pre-window (`prove-host-dispatch-db.ts`).
  const plant = hopPlantOf(state.canaries, urlHandles, usedHandles)
  const dbPreWindow = await brokerHopPreWindow(core, state, pre, signal, plant, dial)
  // C94 M1: the viewers' clean twins render before the round's first state change, and again before its nonce write.
  await captureRenderSweepTwinsBeforeWrite(state, pre, () => roundRenderSweepOf(core, state))
  // C104a E3: a carrier-isolated (frozen) host ride never re-authenticates. A session-ending round's post-end hops
  // disable auto re-auth in its round send view (`prove-session-lifecycle-custody.ts` `sessionEndingAutoReauth`).
  const rideFrozen = hostRideAutoReauthOf(core, persona) === 'disabled'
  if (rideFrozen) core.onCounter?.('coding_prove.persona_ride.auto_reauth_disabled')
  const lone = hopVaultAtomOf(state, { persona, method, path: resolvedUrl.pathname })
  return ok({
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
    ...resolved,
    ...{ ride, secrets, jarBearer: NO_JAR_BEARER },
    disableAutoReauth: rideFrozen || lone.kind !== 'none',
    wireArm: 'hop' as const,
    dial,
    plant,
    sessionKey: rateLimitHopSessionOf(state, persona, rawReq),
    hopRole: role,
    dbPreWindow,
    hostCookieCustody: lone,
  })
}

/** An answered hop carried >= 1 host-computed `stepUpFactor` code. */
const STEP_UP_FACTOR_DISPATCHED_COUNTER = 'coding_prove.step_up.factor_dispatched'

/** A recorded hop sealed the structured byte body it sent (`wireRequestBody`). */
const WIRE_BODY_SEALED_COUNTER = 'coding_prove.wire_body.sealed'

/** The hop's surfaceable route; a decoy, fork replay or host cookie-custody readback is host-internal (no stamp). */
function routeStampOf(
  state: RoundState,
  p: PreparedExchange,
): { readonly routeStamp?: RuntimeRouteStamp } {
  if (p.wireArm !== 'hop' || p.hostCookieCustody.kind !== 'none') return {}
  const { origin, pathname: path } = p.resolvedUrl
  const wireRoute = wireRouteOf({ rawRequestUrl: p.rawReq.url, origin, path })
  return { routeStamp: { round: state.round, wireRoute } }
}

/** The wire form a send of `p` carries now (a factor code whose step was spent meanwhile waits for the next one). */
async function drawHopWire(
  core: ProveHostCore,
  state: RoundState,
  p: PreparedExchange,
  pause: (wait: () => Promise<void>) => Promise<void>,
): Promise<HopWireForm> {
  const { secrets } = p
  return secrets.kind === 'none'
    ? { headers: p.resolvedHeaders, body: p.resolvedBody, secrets: NO_HOP_VAULT_SECRETS }
    : atUnspentFactorStep(core, state, p.signal, () => secrets.draw(p), pause)
}

/**
 * The wire leg of one prepared hop under its resolved quiesce admission (throttle deferrals paced, never failed). The
 * hop is the last user of `quiesce`: a throttle sleep may yield its hold (the token is then released), so a caller
 * sending a later hop on the same admission threads {@link sendAdmittedExchange}'s live admission instead.
 */
export async function sendPreparedExchange(
  core: ProveHostCore,
  state: RoundState,
  p: PreparedExchange,
  quiesce: ProveHopQuiesce,
): Promise<SentExchange> {
  return (await sendAdmittedExchange(core, state, p, quiesce)).sent
}

/** {@link sendPreparedExchange} plus the admission the hop was finally answered on (re-resolved after a yield). */
async function sendAdmittedExchange(
  core: ProveHostCore,
  state: RoundState,
  p: PreparedExchange,
  quiesce: ProveHopQuiesce,
): Promise<{ readonly sent: SentExchange; readonly admission: ProveHopQuiesce }> {
  let sentOrder = 0
  let releases: readonly NonceRelease[] = []
  let admission = quiesce
  const origin = p.resolvedUrl.origin
  const aroundWait = async (wait: () => Promise<void>): Promise<void> => {
    if (admission.kind !== 'round_lease') return wait()
    yieldRoundSubspanHold(core, state.session, origin, admission.leaseToken, p.dial)
    await wait()
    // Re-resolve: the held lease (quiet window / not yielded), else a fresh hold (or lock-free admission).
    admission = await roundHopQuiesceOf(core, state, origin, p.signal, p.plant, p.dial)
  }
  const { res, wire } = await sendThroughThrottle(
    core,
    state.clock,
    p.signal,
    p.method,
    async () => {
      // Drawn per attempt: a throttled hop's code may have expired while it waited.
      const wire = await drawHopWire(core, state, p, aroundWait)
      // First hand-off wins: a throttled re-admission never narrows the span (fail closed).
      if (sentOrder === 0) {
        sentOrder = nextHostTick(state)
        // Before the send: one the transport refuses, aborts or loses leaves its release unsettled.
        releases = recordNonceRelease(state, wirePlanesOf(p), p.recipient, 'http', core.onCounter)
      }
      const res = await core.sendFn(
        p.ride.kind === 'jar' ? ANONYMOUS_PERSONA : p.persona,
        {
          method: p.method,
          url: p.resolvedHref,
          headers: jarBearerHeaders(p.jarBearer, wire.headers, 'wire'),
          ...(p.resolvedWireBody ?? {}),
          ...(!p.wireBody && wire.body !== undefined ? { body: wire.body } : {}),
          ...(p.rawReq.skipOrigin !== undefined ? { skipOrigin: p.rawReq.skipOrigin } : {}),
          ...(p.rawReq.csrf !== undefined ? { csrf: p.rawReq.csrf } : {}),
          ...(p.followRedirects ? { followRedirects: true } : {}),
          ...(p.disableAutoReauth ? { disableAutoReauth: true } : {}),
          // The real hop must start from the cookies its decoy started from: what the decoy's answer sets is dropped.
          ...(p.wireArm === 'chain_ablation_decoy' ? { discardResponseCookies: true } : {}),
          ...forkDialWireOf(p.dial),
          ...retryAfterWireOf(hopRetryAfterPolicyOf(state, p)),
          session: p.sessionKey,
          round: { kind: 'round', session: state.session },
          caller: state.caller,
          ...(admission.kind === 'round_lease' ? { leaseToken: admission.leaseToken } : {}),
          // This round's host canary ledger so far: the egress attests these inside binary upload bytes.
          roundMints: state.canaries.map(c => c.plaintext),
          ...(wire.secrets.kind === 'substituted'
            ? { hostVaultSecrets: wire.secrets.masks.map(m => m.value) }
            : {}),
          ...execMintsWireOf(state),
          ...routeStampOf(state, p),
          // A round-0 explore hop rides its dial's `ExploreCustody`: shared recon (non-destructive) or an S_0 fork.
          hopCustody: hopCustodyOf(core, state.explore, p.dial),
          ...(p.hostCookieCustody.kind === 'none'
            ? {}
            : { hostCookieCustody: p.hostCookieCustody }),
        },
        p.signal,
        // Explore rounds carry zero custody: no stamp is ever minted on the process host oracle.
        state.explore
          ? undefined
          : p.wireArm === 'chain_ablation_decoy'
            ? chainAblationStamper
            : proveExchangeStamper(
                core.mintOracle,
                custodyMintsOf(state, p.usedHandles),
                p.resolvedWireBody?.multipartParts,
              ),
      )
      return { res, wire }
    },
    aroundWait,
  )
  if (p.secrets.kind === 'carried' && p.secrets.carriesFactor)
    core.onCounter?.(STEP_UP_FACTOR_DISPATCHED_COUNTER)
  return { sent: { res, sentOrder, doneOrder: nextHostTick(state), wire, releases }, admission }
}

/**
 * The request target of a recorded `user.fetch` or page hop: the bare path every host reader compares, with the
 * single-value `query` record never apart from the `pathAndQuery` that keeps each ordered pair (the kernel view reads
 * the pairs whenever the record cannot carry them all).
 */
export const recordedTargetOf = (
  url: URL,
): Pick<RecordedRoundExchange, 'origin' | 'path' | 'pathAndQuery' | 'query'> => ({
  origin: url.origin,
  path: url.pathname,
  pathAndQuery: `${url.pathname}${url.search}`,
  query: queryRecordOf(url),
})

/** Record one answered hop on the round (seq, exchange id, canary attribution, persona custody). */
export function recordPreparedExchange(
  core: ProveHostCore,
  state: RoundState,
  p: PreparedExchange,
  sent: SentExchange,
): Result<RecordedRoundExchange, NoAnswer> {
  const { res } = sent
  const { persona, rawReq, resolvedUrl, usedHandles } = p
  // 204 / HEAD / header-less transports: never let an absent body or header map crash the round. A substituted vault
  // value a target echoes back is masked before the round records (and the script reads) the response.
  const vaultMasked = maskHopVaultEcho(sent.wire.secrets, {
    headers: res.headers ?? {},
    body: typeof res.body === 'string' ? res.body : '',
    ...(res.trailers ? { trailers: res.trailers } : {}),
    ...(res.binaryCustody ? { binaryCustody: res.binaryCustody } : {}),
  })
  const echo = readJarBearerAnswer(p.jarBearer, res.status, vaultMasked)
  const { headers: resHeaders, body: resBody } = echo
  const pInfo = personaInfoOf(core, persona)
  const attested = res.credentialFingerprint
  const fingerprint = exchangeCredentialFingerprintOf(core, persona, { kind: 'http', attested })
  if (isErr(fingerprint)) return fingerprint
  const credFp = fingerprint.value
  const wire: RuntimeHttpResponse = res // DJ-RCP S3: a cut response `Set-Cookie` line seals `header_truncated`
  const jarLineage = hopJarLineageOf({
    jarLineage: wire.jarLineage,
    responseSetCookieHeaderTruncated: wire.responseSetCookieHeaderTruncated,
  })
  // A host-substituted vault value rides the wire only: the round records its labeled request form.
  const view =
    sent.wire.secrets.kind === 'substituted'
      ? { headers: sent.wire.secrets.labeledHeaders, body: sent.wire.secrets.labeledBody }
      : { headers: p.resolvedHeaders, body: p.resolvedBody }
  const committed = commitRoundExchange(core, state, {
    channel: 'http',
    recorderExchangeId: resHeaders[EXCHANGE_ID_HEADER] ?? null,
    persona,
    usedHandles,
    status: res.status,
    // A claimed `kovo.diff` probe hop never plants an owner canary (its later `probe` binding is the same tag).
    roleTag: p.hopRole ?? null,
    sentOrder: sent.sentOrder,
    doneOrder: sent.doneOrder,
    build: ({ exchangeId, seq }) => ({
      exchangeId,
      seq,
      ...recordedTargetOf(resolvedUrl),
      method: p.method,
      rawRequestUrl: rawReq.url,
      rawRequestHeaders: p.rawHeaders,
      rawRequestBody: p.rawBody,
      requestHeaders: jarBearerHeaders(p.jarBearer, view.headers, 'label'),
      requestBody: view.body,
      requestJson: tryParseJson(view.body),
      ...(p.resolvedWireBody ? { wireRequestBody: p.resolvedWireBody } : {}),
      status: res.status,
      responseHeaders: resHeaders,
      responseBody: resBody,
      responseJson: parseStructuredProveResponse(resBody, resHeaders),
      ...(echo.binaryCustody ? { binaryCustody: echo.binaryCustody } : {}),
      ...(echo.trailers ? { responseTrailers: echo.trailers } : {}),
      ...(res.headerCustody ? { headerCustody: res.headerCustody } : {}),
      ...(res.wireRequest ? { wireRequest: res.wireRequest } : {}),
      ...(res.egressIp ? { egressIp: res.egressIp } : {}),
      ...(res.evidenceInvalid ? { evidenceInvalid: res.evidenceInvalid } : {}),
      ...(res.sessionDoubt ? { sessionDoubt: true } : {}),
      ...sessionFieldsOf(res.personaSession, rawReq.role),
      // DJ-RCP S3: the jar lineage rides only beside the broker-attested fingerprint (never a persona-directory one).
      ...(attested && credFp === attested && jarLineage ? { jarLineage } : {}),
      actorPersona: persona,
      actorTenant: pInfo.tenant,
      actorRole: pInfo.role,
      credentialFingerprint: credFp,
      ...(rawReq.role ? { roleTag: rawReq.role } : {}),
      usedHandles: [...usedHandles],
    }),
  })
  settleNonceReleases(sent.releases, committed.exchangeId)
  if (res.personaSession) voidSessionGaps(state.exchanges, res.personaSession, core.onCounter)
  if (committed.wireRequestBody) core.onCounter?.(WIRE_BODY_SEALED_COUNTER)
  recordForkScope(state, committed.exchangeId, p, res.forkSession ?? UNREAD_FORK_SESSION)
  if (wire.jarSnapshot) committedHostHopOf(committed).stampJarSnapshot(wire.jarSnapshot)
  return ok(committed)
}

/** The persona's registered host ride's re-auth policy (`broker` for every non-host persona). */
function hostRideAutoReauthOf(core: ProveHostCore, persona: string): 'broker' | 'disabled' {
  const slot = core.hostPersonaSessions.get(persona)
  return slot?.kind === 'registered' ? rideAutoReauth(slot.rides) : 'broker'
}

/**
 * One host-synthesized control send (anonymous control or brokered causal arm). An origin-down gateway flap (502–504,
 * edge 52x) is no control verdict, so it earns the registered resend budget (`HOST_CONTROL_ORIGIN_DOWN_RESENDS`;
 * never a loop; 2xx / 4xx / 500 stand). An anonymous send on the `control` jar rides the jar its origin's warm-up
 * left it ({@link anonControlJarOf}: the round's `unarmed` jar once that warm-up armed no anti-forgery pair). A pre-probe
 * arm inherits its probe hop's universe through `dialSource`; a settlement-time control resolves the round's. A
 * `made_up_twin` lane sends no jar of the round's: the broker gives the made-up account one of its own.
 */
async function sendHostControl(
  core: ProveHostCore,
  state: RoundState,
  persona: string,
  req: ProveHttpRequest,
  lane: 'round' | AnonControlLane,
  dialSource: HopDialSource,
): Promise<Result<RecordedRoundExchange, NoAnswer>> {
  const jar = typeof lane === 'string' ? lane : 'absent'
  const rides =
    jar === 'control' && persona === ANONYMOUS_PERSONA && URL.canParse(req.url)
      ? await anonControlJarOf(state, new URL(req.url).origin, surfaceDialOf(state, dialSource))
      : jar
  // A persona's round control rides the round's ONE per-persona resolver (the session its script hops ride); an
  // anonymous round control keeps the round session, never keying the anonymous id into a persona session.
  // The target denies an anonymous control before it uses up the code: the probe after it may send the same one.
  const sender: FactorSender =
    persona === ANONYMOUS_PERSONA ? { kind: 'host_control' } : { kind: 'persona', persona }
  const sessionKey =
    rides !== 'round'
      ? roundEphemeralJarSessionKey(state.session, rides)
      : persona === ANONYMOUS_PERSONA
        ? state.session
        : state.personaSessionOf(persona)
  return sendWithOriginDownResend(
    async () => {
      const prepared = await prepareHop(
        ...([core, state, persona, req, false] as const),
        () => factorsOnlyPlaneOf(state, sender),
        dialSource,
        sentAs => nonceRecipientOf(core, sentAs),
      )
      if (isErr(prepared)) return prepared
      const pins = typeof lane === 'string' ? {} : { hostCookieCustody: lane }
      return sendPreparedHop(core, state, { ...prepared.value, sessionKey, ...pins })
    },
    sent => isOk(sent) && classifyTargetLoadStatus(sent.value.status) === 'origin_down',
    () => core.onCounter?.('coding_prove.anon_control.origin_down_resend'),
  )
}

/**
 * One settlement-time anonymous send. The `absent` jar is released once answered: no absent-object control and no made-up
 * twin shares it.
 */
async function sendAnonControl(
  core: ProveHostCore,
  state: RoundState,
  req: ProveHttpRequest,
  lane: AnonControlLane,
): Promise<Result<RecordedRoundExchange, NoAnswer>> {
  try {
    return await sendHostControl(core, state, ANONYMOUS_PERSONA, req, lane, ROUND_DIAL)
  } finally {
    if (lane === 'absent' || typeof lane !== 'string')
      core.wire.endSession(roundEphemeralJarSessionKey(state.session, 'absent'))
  }
}

/** The universe whose CSRF warm-up a control reads: its probe hop's, else the round's current one. */
const surfaceDialOf = (state: RoundState, source: HopDialSource): HopDial =>
  source.kind === 'inherit' ? source.dial : activeDialOf(state.fork)

/**
 * The round's causal-arm send on `jar` (the round's own, or an ephemeral class: the credential-free `control` jar):
 * the arm's request under its host-owned role tag (a failed anonymous one is counted; the sandwich reads every one).
 */
const hostArmDispatch =
  (
    core: ProveHostCore,
    state: RoundState,
    jar: 'round' | RoundEphemeralJarClass,
    dialSource: HopDialSource,
  ): ArmDispatch<CausalArm, NoAnswer> =>
  async arm => {
    const { role: _priorTag, ...request } = arm.request
    const tagged = arm.role === null ? request : { ...request, role: arm.role }
    const failed = (kind: 'transport' | 'error'): void => {
      if (arm.persona === ANONYMOUS_PERSONA)
        core.onCounter?.(`coding_prove.anon_control_failed.${kind}`)
    }
    try {
      const sent = await sendHostControl(core, state, arm.persona, tagged, jar, dialSource)
      if (isErr(sent)) failed('transport')
      return sent
    } catch (bug) {
      failed('error')
      throw bug
    }
  }

/**
 * An anonymous causal arm's send on the round's isolated `control` jar (C105): an unsafe arm's foreign anti-forgery
 * carriers (`withoutForeignAntiForgery`) are stripped once that jar holds the anonymous principal's own pair, so the
 * broker binds that pair and a token refusal is never credited as an anonymous denial. A delete's pre-probe control
 * (`delete_anon_control`) answered by a redirect is then closed like a settlement-time control's
 * (`closeCredentialFreeRedirect`), before the probe: no later replay can witness the object.
 */
function hostAnonControlArmDispatch(
  core: ProveHostCore,
  state: RoundState,
  dialSource: HopDialSource,
): ArmDispatch<CausalArm, NoAnswer> {
  const sendArm = hostArmDispatch(core, state, 'control', dialSource)
  const send: typeof sendArm = async arm => {
    const control = await sendArm(arm)
    if (isOk(control) && arm.code === 'delete_anon_control') {
      const read = isReplaySafeReadMethod(arm.request.method ?? 'GET')
      await closeCredentialFreeRedirect(core, control.value, arm.request, read, (req, jar) =>
        sendHostControl(core, state, ANONYMOUS_PERSONA, req, jar, dialSource),
      )
    }
    return control
  }
  return async arm => {
    const { request } = arm
    if (isReplaySafeReadMethod(request.method ?? 'GET') || !URL.canParse(request.url))
      return send(arm)
    const plane = await withoutForeignAntiForgery(
      state,
      new URL(request.url).origin,
      surfaceDialOf(state, dialSource),
      { headers: asRawCallerHeaders(request.headers ?? {}), body: request.body },
      name => core.onCounter?.(name),
    )
    const body = plane.body === undefined ? {} : { body: plane.body }
    return send({ ...arm, request: { ...request, headers: plane.headers, ...body } })
  }
}

/**
 * The round's pre-probe arm sends: an anonymous arm on the isolated `control` jar ({@link hostAnonControlArmDispatch}),
 * a persona arm on `personaJar` (the round's own jar for a `kovo.http` hop; a live page round's `control` jar).
 */
export function hostPreProbeArmDispatch(
  core: ProveHostCore,
  state: RoundState,
  personaJar: 'round' | RoundEphemeralJarClass,
  dialSource: HopDialSource,
): ArmDispatch<CausalArm, NoAnswer> {
  const anon = hostAnonControlArmDispatch(core, state, dialSource)
  const persona = hostArmDispatch(core, state, personaJar, dialSource)
  return arm => (arm.persona === ANONYMOUS_PERSONA ? anon(arm) : persona(arm))
}

/** The pre-probe spine's lanes for a probe hop whose own persona arms ride `personaJar`. */
export const hostPreProbeLanes = (
  core: ProveHostCore,
  state: RoundState,
  personaJar: 'round' | RoundEphemeralJarClass,
  dialSource: HopDialSource,
): PreProbeLanes => ({
  hop: hostPreProbeArmDispatch(core, state, personaJar, dialSource),
  round: hostPreProbeArmDispatch(core, state, 'round', dialSource),
})

/**
 * The post-probe (or delete's pre-probe) anonymous control of one recorded probe. A `kovo.ws` probe's control is an
 * anonymous WebSocket upgrade of its own plan (never an HTTP request), keyed on its ordered decoded operations, plus the
 * anonymous control of each ticket readback its conversation handed off; an HTTP probe's is the C105 isolated control.
 */
export async function ensureAnonControl(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedRoundExchange,
  plan: AnonControlPlan = ANY_ANON_CONTROL,
): Promise<void> {
  if (probe.method === WS_METHOD) {
    return ensureStreamAnonControls(core, state, probe, plan, readback =>
      ensureAnonControl(core, state, readback, plan),
    )
  }
  return runIsolatedAnonControl(core, state, probe, plan, (req, jar) =>
    sendAnonControl(core, state, req, jar),
  )
}

/**
 * The C105 isolated anonymous control of `src` (an HTTP exchange) under `plan`, its FIRST send (the control itself,
 * never a redirect closure, a server-error anchor read or an untagged absent-object control) bound to the host-owned slot `role`: the anonymous replay a
 * tag-free `kovo.diff` round leaves to the host (`prove-protocol-state-diff-synthesis.ts`).
 */
export function sendRoleAnonControl(
  core: ProveHostCore,
  state: RoundState,
  src: RecordedRoundExchange,
  plan: AnonControlPlan,
  role: string,
): Promise<void> {
  let first = true
  return runIsolatedAnonControl(core, state, src, plan, (req, jar) => {
    const isControl = first && req.role !== undefined
    const tagged = isControl ? { ...req, role } : req
    first = false
    return sendAnonControl(core, state, tagged, jar)
  })
}
