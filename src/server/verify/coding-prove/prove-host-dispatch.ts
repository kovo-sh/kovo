/**
 * Prove-host wire dispatch (`layer: verify`): one brokered `kovo.http` exchange (mint substitution on
 * egress, scope pinning, custody stamping, round recording, host pre-probe causal arms via `brokerPreProbeArms` on a
 * `kovo.diff` probe phase's first hop) and
 * the mandatory anonymous control replay (a `kovo.ws` probe's stream controls: `prove-stream-controls.ts`).
 */
import type {
  RuntimeHostCookieCustody,
  RuntimeHttpResponse,
  RuntimeRouteStamp,
} from '../../core/ports/kovo-scan-runtime-http.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import { OWNER_SENDER, type FactorSender } from '../../boundary/auth/factor-custody.ts'
import { asRawCallerHeaders } from '../../core/http/header-planes.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { hopJarLineageOf } from '../../boundary/transport/broker-response-custody.ts'
import { sendWithOriginDownResend } from './auto-armer/engine.ts'
import { classifyTargetLoadStatus } from '../../target-load-policy.ts'
import { chainAblationStamper, proveExchangeStamper } from './prove-exchange-custody.ts'
import { resolveProveWire, sendChainDecoyFirst } from './prove-chain-ablation.ts'
import { ANONYMOUS_PERSONA } from './persona-aliases.ts'
import { anonTargetRoutingHeaders } from './prove-anon-replay-headers.ts'
import { attributeCanaryMints } from './support/prove-exchange-custody-leaves.ts'
import { effectiveRoundSignal } from './prove-round-lifecycle.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import { nextHostTick, recordHostOrder } from './prove-host-order.ts'
import { wireRouteOf } from './prove-wire-diff.ts'
import { WS_EXCHANGE_METHOD as WS_METHOD } from './prove-ws-fact.ts'
import { ensureStreamAnonControls } from './prove-stream-controls.ts'
import { ProveHttpTransportError, proveSendFailureOf } from './prove-transport-error.ts'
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
  carriesRoundSecretPlaceholder,
  factorHandlesOf,
  roundSecretCustodyOf,
} from './prove-secret-placeholders.ts'
import {
  JAR_VAULT_SECRET_SUBSTITUTED_COUNTER,
  maskHopVaultEcho,
  NO_HOP_SECRETS,
  NO_HOP_VAULT_SECRETS,
  prepareHopSecrets,
  type HopSecretDraw,
  type HopSecretPlane,
  type HopWireForm,
} from './prove-hop-vault-secrets.ts'
import { rideAutoReauth } from './prove-carrier-projection.ts'
import { queryRecordOf } from './prove-exchange-views.ts'
import {
  proveWireBodyHandleCarrier,
  proveWireBodyOf,
  proveWireBodyTranscript,
  rememberProveWireBody,
  type ProveWireBody,
} from './prove-wire-body.ts'
import {
  roundHopQuiesceOf,
  yieldRoundSubspanHold,
  type ProveHopQuiesce,
} from './prove-round-quiesce.ts'
import { hopPlantOf, type HopPlantProvenance } from './prove-quiet-window.ts'
import { hopMintHandlesOf } from './prove-hop-mint-handles.ts'
import { drainPageCreateLanding } from './prove-page-create-span.ts'
import { sendThroughThrottle } from './prove-hop-throttle.ts'
import {
  dispatchPersonaOf,
  exchangeCredentialFingerprintOf,
  personaInfoOf,
  type ProveHostCore,
} from './prove-host-core.ts'
import {
  brokerHopPreWindow,
  sealDbBracketOnProbeArrival,
  type HopDbPreWindow,
} from './prove-host-dispatch-db.ts'
import { claimDiffProbeHop } from './prove-diff.ts'
import type { ControlFirstDispatch } from './prove-control-first-arms.ts'
import {
  captureRenderSweepTwinsBeforeWrite,
  roundRenderSweepOf,
} from './prove-browser-exec-settlement.ts'
import type { ArmDispatch } from './prove-arm-sandwich.ts'
import {
  roundEphemeralJarSessionKey,
  type RoundEphemeralJarClass,
} from '../../boundary/transport/broker-jar-csrf-preflight.ts'
import { runIsolatedAnonControl } from './tactics/anon-control.tactic.ts'
import { withoutForeignAntiForgery } from './tactics/anon-control.tactic.ts'
import { acquireSurfaceCsrfPreWindow, anonControlJarOf } from './auto-armer/csrf-surface.ts'
import { ANY_ANON_CONTROL, type AnonControlPlan, type CausalArm } from './prove-arm-plan.ts'
import { custodyMintsOf, hostMintedExchangeId, type RoundState } from './prove-round-state.ts'
import { retryAfterWireOf } from './prove-rate-limit-probe.ts'
import {
  forkDialWireOf,
  hopCustodyOf,
  hopDialOf,
  ROUND_DIAL,
  recordForkScope,
  sendForkIsolatedDecoy,
  type HopDial,
  type HopDialSource,
} from './prove-fork-universe.ts'
import { assertNoLivePrincipalWrite } from './prove-live-principal-seal.ts'
import { activeDialOf } from './prove-fork-round-ledger.ts'
import { atUnspentFactorStep } from './prove-step-up-factor-mint.ts'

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

/** The wire + record legs of one prepared hop under its round's quiesce admission (`kovo.http`, memberAlive). */
export async function dispatchPreparedExchange(
  core: ProveHostCore,
  state: RoundState,
  prepared: PreparedExchange,
): Promise<RecordedRoundExchange> {
  let sent: SentExchange
  try {
    // A proof hop rides its round's exclusive origin quiesce lease (acquired on the round's first hop there); an
    // explore hop carries none, so the transport admits it on its own per-hop barrier lease (yielding to proof holds).
    let admission = await roundHopQuiesceOf(
      core,
      state,
      prepared.resolvedUrl.origin,
      prepared.signal,
      prepared.plant,
    )
    // A chain value hop's ablation decoy is answered strictly before the real request reaches the transport. The real
    // hop rides the decoy's LIVE admission: a throttled decoy may have yielded the round's hold and re-resolved it.
    const authenticated = personaInfoOf(core, prepared.persona).authenticated
    await sendChainDecoyFirst(
      state,
      core.targetOrigin,
      { ...prepared, authenticated },
      async d => {
        const decoy: PreparedExchange = {
          ...{ ...prepared, ...d, wireArm: 'chain_ablation_decoy' },
          secrets: NO_HOP_SECRETS,
        }
        // P5C: inside a probe fork the decoy runs on its own replayed sibling fork (`prove-fork-universe.ts`).
        const isolated = await sendForkIsolatedDecoy(core, state, decoy, async hop => {
          const decoySent = await sendAdmittedExchange(core, state, hop, admission).catch(err => {
            throw proveSendFailureOf(err, 'http')
          })
          admission = decoySent.admission
          return decoySent.sent
        })
        const ledger: PreparedExchange = { ...isolated.decoy, persona: d.ledgerActor }
        return recordPreparedExchange(core, state, ledger, isolated.sent).exchangeId
      },
      (name, delta) => core.onCounter?.(name, delta),
    )
    sent = await sendPreparedExchange(core, state, prepared, admission)
  } catch (err) {
    throw proveSendFailureOf(err, 'http')
  }
  const recorded = recordPreparedExchange(core, state, prepared, sent)
  await sealDbBracketOnProbeArrival(core, state, prepared, recorded)
  return recorded
}

/** One `kovo.http` request resolved for the wire (handles substituted, scope pinned) but not yet sent. */
export interface PreparedExchange {
  readonly persona: string
  readonly rawReq: ProveHttpRequest
  readonly followRedirects: boolean
  readonly signal: AbortSignal
  readonly method: string
  readonly rawHeaders: NonNullable<HeaderBag>
  readonly rawBody: string | undefined
  readonly wireBody: ProveWireBody | undefined
  readonly usedHandles: ReadonlySet<string>
  readonly resolvedHref: string
  readonly resolvedUrl: URL
  readonly resolvedHeaders: NonNullable<HeaderBag>
  readonly resolvedWireBody: ProveWireBody | undefined
  readonly resolvedBody: string | undefined
  /**
   * `carried`: `resolvedHeaders` / `resolvedBody` still hold secret placeholders. Each send draws its own wire form
   * ({@link SentExchange.wire}) and the round records the labeled one (`prove-hop-vault-secrets.ts`).
   */
  readonly secrets: HopSecretDraw
  /** Broker 401 re-auth retry off: after a recorded revocation event, or a host-brokered memberAlive read (H3). */
  readonly disableAutoReauth: boolean
  /**
   * `chain_ablation_decoy`: a chain value ablation control (stamped `ablation_control`, never custody); `fork_replay`: a
   * probe-fork hop replayed verbatim on a decoy's sibling fork (no custody stamp, never recorded on the round).
   */
  readonly wireArm: 'hop' | 'chain_ablation_decoy' | 'fork_replay'
  /** P5C: where the hop's socket dials (captured at prepare time: the live target, or a checked-out fork universe). */
  readonly dial: HopDial
  /** C100 M3: the hop's host plant provenance (its URL's planted twin keys), input of its isolation witness. */
  readonly plant: HopPlantProvenance
  /** The round jar session key the hop rides (the round's own, or one of its ephemeral anonymous control jars). */
  readonly sessionKey: string
  /** The hop's settlement tag at send time: a host arm's own tag, or `probe` on a claimed `kovo.diff` probe hop. */
  readonly hopRole: string | undefined
  /**
   * P27-KU1: whether the round's DB write bracket opened on this hop (its landing reads `s2PostProbe`, E8); DB-BINDING
   * S2: the owner-create span's `sPreProbe` when the hop is a candidate probe (its landing seals that span).
   */
  readonly dbPreWindow: HopDbPreWindow
  /** DJ-AFL S3b: the host readback bracket's raw `Cookie` custody / frozen-fork swap (`none`: every other hop). */
  readonly hostCookieCustody: { readonly kind: 'none' } | RuntimeHostCookieCustody
}

/**
 * Everything a hop does before the wire: persona / scope / redirect checks fail closed here, mint handles resolve, and
 * a due pre-probe anonymous control is sent. `kovo.sync` prepares EVERY arm before it releases any of them. The hop
 * runs on the host queue (outside the realm watchdog): `scriptReq` is read only as a script-free host snapshot.
 */
export async function prepareExchange(
  core: ProveHostCore,
  state: RoundState,
  requestedPersona: string,
  scriptReq: ProveHttpRequest,
  followRedirects: boolean,
): Promise<PreparedExchange> {
  // An anonymous script hop may be the owner's own sign-in, so it counts as the owner's.
  const plane = (persona: string): HopSecretPlane =>
    factorsOnlyPlaneOf(
      state,
      personaInfoOf(core, persona).authenticated ? { kind: 'persona', persona } : OWNER_SENDER,
    )
  return prepareHop(core, state, requestedPersona, scriptReq, followRedirects, plane, ROUND_DIAL)
}

/** A raw hop's secret plane: `stepUpFactor` handles of its round resolve, every other placeholder refuses it. */
const factorsOnlyPlaneOf = (state: RoundState, sender: FactorSender): HopSecretPlane => ({
  kind: 'factors_only',
  sender,
  custody: roundSecretCustodyOf(state),
})

/**
 * A `kovo.jar()` hop (`anonymous` on the jar's own session key): {@link prepareExchange} whose `user.secret`
 * placeholders resolve to the wire from the registries of the round that owns the jar (`owner`).
 */
export function prepareJarExchange(
  core: ProveHostCore,
  state: RoundState,
  owner: RoundState,
  scriptReq: ProveHttpRequest,
): Promise<PreparedExchange> {
  const plane = (): HopSecretPlane => ({
    kind: 'substitute_vault',
    custody: roundSecretCustodyOf(owner),
  })
  return prepareHop(core, state, ANONYMOUS_PERSONA, scriptReq, false, plane, ROUND_DIAL)
}

async function prepareHop(
  core: ProveHostCore,
  state: RoundState,
  requestedPersona: string,
  scriptReq: ProveHttpRequest,
  followRedirects: boolean,
  secretPlaneOf: (persona: string) => HopSecretPlane,
  dialSource: HopDialSource,
): Promise<PreparedExchange> {
  const rawReq = snapshotRealmInput(
    scriptReq,
    'req',
    NO_REALM_HANDLES,
    httpMisuse,
  ) as ProveHttpRequest
  if (followRedirects && !state.explore) {
    throw new ProveSandboxApiMisuseError(
      'kovo.http: followRedirects is explore-only; a proof exchange pairs one request with its own response',
      "kovo.http(persona, { url, method }) // follow a redirect with a second kovo.http on its 'location'",
    )
  }
  const persona = dispatchPersonaOf(core, state, requestedPersona, 'round_dial')
  const secretPlane = secretPlaneOf(persona)
  const signal = effectiveRoundSignal(state.signal)
  if (signal.aborted) {
    throw new ProveHttpTransportError(
      `round ${state.round} aborted: ${String(signal.reason)}`,
      'round_aborted',
    )
  }
  // A live page's owner create lands its DB reads before any later hop (or its warm-up and arms) reaches the wire.
  await drainPageCreateLanding(state)
  const method = (rawReq.method ?? 'GET').toUpperCase()
  const rawHeaders: Record<string, string> = {}
  for (const [k, v] of Object.entries(rawReq.headers ?? {})) {
    rawHeaders[k] = String(v)
  }
  // An unauthenticated hop rides no vault frame: it carries the target-wide routing selector every persona's frame sends.
  if (!personaInfoOf(core, persona).authenticated)
    Object.assign(
      rawHeaders,
      Object.fromEntries(
        anonTargetRoutingHeaders(core.personaMap.values(), Object.keys(rawHeaders)),
      ),
    )
  const wireBody = proveWireBodyOf(rawReq)
  let rawBody = wireBody ? proveWireBodyTranscript(wireBody) : rawReq.body
  if (rawBody === undefined && rawReq.json !== undefined) {
    rawBody = JSON.stringify(rawReq.json)
    const hasContentType = Object.keys(rawHeaders).some(k => k.toLowerCase() === 'content-type')
    if (!hasContentType) rawHeaders['content-type'] = 'application/json'
  }

  // Fail closed with zero hops: a `user.secret` / `kovo.users.disposable()` placeholder never rides a raw hop as text
  // (a `kovo.jar()` hop substitutes its vault placeholders below, after mint resolution).
  const carriers = hopCarriersOf(rawReq.url, rawHeaders, rawBody, wireBody)
  refuseCredentialPlaceholders(core, state, secretPlane, carriers)
  if (carriesFactorLabel(secretPlane.custody, carriers))
    throw httpMisuse('a recorded stepUpFactor label is no code; send the kovo.mint handle itself')
  const headers = asRawCallerHeaders(rawHeaders)
  const raw = { url: rawReq.url, headers, wireBody, body: rawBody }
  const factors = factorHandlesOf(secretPlane.custody)
  const { urlHandles, usedHandles } = hopMintHandlesOf(state.mints, factors, raw, core.onCounter)
  // A binary body's handle substitution refuses with its own reason (`binary_substitution_length_mismatch`).
  const resolved = asMisuse(() => resolveProveWire(core.targetOrigin, state.mints, raw))
  const { resolvedHref, resolvedUrl, resolvedHeaders, resolvedBody } = resolved
  // Again on the resolved carriers: a mint's plaintext can complete a credential placeholder the raw text only held in
  // parts, and the factor substitution below reads the same registry.
  refuseCredentialPlaceholders(
    core,
    state,
    secretPlane,
    hopCarriersOf(resolvedHref, resolvedHeaders, resolvedBody, resolved.resolvedWireBody),
  )
  if (!core.allowedOrigins.has(resolvedUrl.origin)) {
    throw new ProveHttpTransportError(
      `origin "${resolvedUrl.origin}" is outside allowedOrigins`,
      'off_scope_origin',
    )
  }
  // The hop's universe, captured now: an auto-forked explore round checks its fork out on its first canonical hop; a
  // hop the fork does not serve re-checks its persona on the shared recon lane (`canonical_only`).
  const dial = await hopDialOf(core, state, resolvedUrl.origin, dialSource, method)
  if (state.explore && dial.kind === 'canonical')
    dispatchPersonaOf(core, state, persona, 'canonical_only')
  await assertNoLivePrincipalWrite(core, state, { dial, method, url: resolvedUrl })
  // Every host pre-hop leg below (pre-probe / control-first arms, CSRF warm-up, render twins) reads the placeholder
  // form: a replay of a vault value refuses fail closed (zero hops), never re-sends or records the plaintext.
  // A `stepUpFactor` handle resolves on each leg instead, to the code valid when that leg is sent.
  const carriesFactor = [...usedHandles].some(h => factors.has(h))
  // The chain's ablation decoy re-sends the hop without its secrets: a refused factor would pass for a refused value.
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
    const lease = core.roundLeases.get(state.session)?.get(origin)?.settled
    if (typeof lease === 'string') yieldRoundSubspanHold(core, state.session, origin, lease)
    return wait()
  })
  if (secretPlane.kind === 'substitute_vault' && secrets.kind === 'carried')
    core.onCounter?.(JAR_VAULT_SECRET_SUBSTITUTED_COUNTER)
  // A `kovo.diff` probe phase's FIRST hop is the round's probe hop (a script request carries no `role`; only a host
  // arm send carries its host-owned tag), so the host arms its pre-probe negative controls on it.
  const role = rawReq.role ?? (claimDiffProbeHop() ? 'probe' : undefined)
  const hop = { persona, role, method, resolvedHref, resolvedUrl, resolvedHeaders }
  const query = queryRecordOf(resolvedUrl)
  const { resolvedWireBody } = resolved
  const pre = { ...hop, query, resolvedBody, resolvedWireBody, usedHandles }
  // C105 W0: the round's anonymous control jar is warmed before the round's first window opens on the origin.
  await acquireSurfaceCsrfPreWindow(core, state, { ...hop, dial })
  // Every pre-probe anonymous arm rides the round's isolated `control` jar (never the round jar: its replay would
  // present only the prober's foreign anti-forgery plane, whose token refusal is no anonymous denial), inside a bound
  // lab DB's bracket pre-window (`prove-host-dispatch-db.ts`).
  const plant = hopPlantOf(state.canaries, urlHandles, usedHandles)
  const dbPreWindow = await brokerHopPreWindow(core, state, pre, signal, plant, dial)
  // C94 M1: `principal_b`'s clean twins render BEFORE a sink-nonce-carrying write reaches the wire.
  await captureRenderSweepTwinsBeforeWrite(state, pre, () => roundRenderSweepOf(core, state))
  // C104a E3: a carrier-isolated (frozen) host ride never re-authenticates. A session-ending round's post-end hops
  // disable auto re-auth in its round send view (`prove-session-lifecycle-custody.ts` `sessionEndingAutoReauth`).
  const rideFrozen = hostRideAutoReauthOf(core, persona) === 'disabled'
  if (rideFrozen) core.onCounter?.('coding_prove.persona_ride.auto_reauth_disabled')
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
    ...resolved,
    ...{ secrets, disableAutoReauth: rideFrozen },
    wireArm: 'hop' as const,
    dial,
    plant,
    sessionKey: state.personaSessionOf(persona),
    hopRole: role,
    dbPreWindow,
    hostCookieCustody: { kind: 'none' },
  }
}

/** An answered hop carried >= 1 host-computed `stepUpFactor` code. */
const STEP_UP_FACTOR_DISPATCHED_COUNTER = 'coding_prove.step_up.factor_dispatched'
/** A raw hop refused for carrying an unsubstituted secret placeholder (zero hops sent). */
export const UNSUBSTITUTED_PLACEHOLDER_COUNTER = 'coding_prove.http.secret_placeholder_refused'

/** Every text a hop's secret placeholders could ride in. */
const hopCarriersOf = (
  url: string,
  headers: Readonly<Record<string, string>>,
  body: string | undefined,
  wireBody: ProveWireBody | undefined,
): readonly string[] => [
  url,
  ...Object.values(headers),
  ...(body === undefined ? [] : [body]),
  ...(wireBody ? [proveWireBodyHandleCarrier(wireBody)] : []),
]

/** A `factors_only` hop never carries a credential placeholder (`user.secret` / `kovo.users.disposable()`). */
function refuseCredentialPlaceholders(
  core: ProveHostCore,
  state: RoundState,
  plane: HopSecretPlane,
  carriers: readonly string[],
): void {
  if (plane.kind !== 'factors_only' || !carriesRoundSecretPlaceholder(state, carriers)) return
  core.onCounter?.(UNSUBSTITUTED_PLACEHOLDER_COUNTER)
  throw new ProveSandboxApiMisuseError(
    'kovo.http: the request carries a user.secret() / kovo.users.disposable() placeholder, which kovo.http never ' +
      'substitutes (the literal placeholder would reach the wire)',
    'anon.loginAs({ label, steps: [{ request: { method, url, headers, body } }] }) // placeholders resolve in ' +
      'loginAs steps, page.fill and kovo.jar().fetch headers / body only',
    'secret_placeholder_unsubstituted',
  )
}

/** Membrane snapshot refusals of a hop's script-supplied input: catchable `sandbox_api_misuse` script errors. */
const httpMisuse = (problem: string): ProveSandboxApiMisuseError =>
  new ProveSandboxApiMisuseError(
    `kovo.http: ${problem}`,
    'kovo.http(persona, { url, method?, headers?, json? })',
  )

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

/** A hop's response with its BH83 host order stamps (handed to the transport / response landed). */
export interface SentExchange {
  readonly res: RuntimeHttpResponse
  readonly sentOrder: number
  readonly doneOrder: number
  /** The headers / body the answered send put on the wire, and what of them the round may record. */
  readonly wire: HopWireForm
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
    : atUnspentFactorStep(core, state, p.signal, secrets.draw, pause)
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
  let admission = quiesce
  const origin = p.resolvedUrl.origin
  const aroundWait = async (wait: () => Promise<void>): Promise<void> => {
    if (admission.kind !== 'round_lease') return wait()
    yieldRoundSubspanHold(core, state.session, origin, admission.leaseToken)
    await wait()
    // Re-resolve: the held lease (quiet window / not yielded), else a fresh hold (or lock-free admission).
    admission = await roundHopQuiesceOf(core, state, origin, p.signal, p.plant)
  }
  const { res, wire } = await sendThroughThrottle(
    core,
    state.clock,
    p.signal,
    async () => {
      // Drawn per attempt: a throttled hop's code may have expired while it waited.
      const wire = await drawHopWire(core, state, p, aroundWait)
      // First hand-off wins: a throttled re-admission never narrows the span (fail closed).
      if (sentOrder === 0) sentOrder = nextHostTick(state)
      const res = await core.sendFn(
        p.persona,
        {
          method: p.method,
          url: p.resolvedHref,
          headers: wire.headers,
          ...(p.resolvedWireBody ?? {}),
          ...(!p.wireBody && wire.body !== undefined ? { body: wire.body } : {}),
          ...(p.rawReq.skipOrigin !== undefined ? { skipOrigin: p.rawReq.skipOrigin } : {}),
          ...(p.rawReq.csrf !== undefined ? { csrf: p.rawReq.csrf } : {}),
          ...(p.followRedirects ? { followRedirects: true } : {}),
          ...(p.disableAutoReauth ? { disableAutoReauth: true } : {}),
          ...forkDialWireOf(p.dial),
          ...retryAfterWireOf(state.retryAfter),
          session: p.sessionKey,
          round: { kind: 'round', session: state.session },
          caller: state.caller,
          ...(admission.kind === 'round_lease' ? { leaseToken: admission.leaseToken } : {}),
          // This round's host canary ledger so far: the egress attests these inside binary upload bytes.
          roundMints: state.canaries.map(c => c.plaintext),
          ...routeStampOf(state, p),
          // A round-0 explore hop rides its dial's `ExploreCustody`: shared recon (non-destructive) or an S_0 fork.
          hopCustody: hopCustodyOf(core, state.explore, p.dial),
          ...(p.hostCookieCustody.kind === 'none'
            ? {}
            : { hostCookieCustody: p.hostCookieCustody }),
        },
        p.signal,
        // Explore rounds carry zero custody: no stamp is ever minted on the process host oracle.
        state.explore || p.wireArm === 'fork_replay'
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
  return { sent: { res, sentOrder, doneOrder: nextHostTick(state), wire }, admission }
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
  // 204 / HEAD / header-less transports: never let an absent body or header map crash the round. A substituted vault
  // value a target echoes back is masked before the round records (and the script reads) the response.
  const echo = maskHopVaultEcho(sent.wire.secrets, {
    headers: res.headers ?? {},
    body: typeof res.body === 'string' ? res.body : '',
    ...(res.trailers ? { trailers: res.trailers } : {}),
    ...(res.binaryCustody ? { binaryCustody: res.binaryCustody } : {}),
  })
  const { headers: resHeaders, body: resBody } = echo
  const pInfo = personaInfoOf(core, persona)
  const attested = res.credentialFingerprint
  const credFp = exchangeCredentialFingerprintOf(core, persona, { kind: 'http', attested })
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
      origin: resolvedUrl.origin,
      method: p.method,
      path: resolvedUrl.pathname,
      pathAndQuery: `${resolvedUrl.pathname}${resolvedUrl.search}`,
      query: queryRecordOf(resolvedUrl),
      rawRequestUrl: rawReq.url,
      rawRequestHeaders: p.rawHeaders,
      rawRequestBody: p.rawBody,
      requestHeaders: view.headers,
      requestBody: view.body,
      requestJson: tryParseJson(view.body),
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
  rememberProveWireBody(committed, p.resolvedWireBody)
  recordForkScope(state, committed.exchangeId, p, res.status)
  if (wire.jarSnapshot) state.jarSnapshots.set(committed.exchangeId, wire.jarSnapshot)
  return committed
}

/** One answered hop as {@link commitRoundExchange} commits it (`kovo.http` hop or a round-bound live page hop). */
export interface RoundExchangeCommit {
  /** The run recorder's id of the exchange (host fact log), else the round mints one from its `seq`. */
  readonly recorderExchangeId: string | null
  readonly persona: string
  readonly usedHandles: ReadonlySet<string>
  readonly status: number
  readonly roleTag: string | null
  /** BH83 host order: handed to the transport / response landed (ticks of the round's one host order ledger). */
  readonly sentOrder: number
  readonly doneOrder: number
  readonly build: (stamp: {
    readonly exchangeId: string
    readonly seq: number
  }) => RecordedRoundExchange
}

/** Listeners of a round's jar rotations (round-scoped: they die with their `RoundState`). */
const JAR_ROTATION_LISTENERS = new WeakMap<RoundState, Set<(origin: string) => void>>()

/** Subscribe to every committed round exchange whose response rotated a jar (`Set-Cookie`); returns unsubscribe. */
export function onRoundJarRotated(
  state: RoundState,
  listener: (origin: string) => void,
): () => void {
  let listeners = JAR_ROTATION_LISTENERS.get(state)
  if (listeners === undefined) JAR_ROTATION_LISTENERS.set(state, (listeners = new Set()))
  listeners.add(listener)
  return () => void listeners.delete(listener)
}

/**
 * THE round exchange ledger commit shared by every channel that records into a round (`kovo.http` hops and round-bound
 * live page hops): one `seq`, one exchange id, canary attribution, host order, the ledger append, then jar-rotation
 * listeners (a round-bound page re-mirrors the round jar the hop rotated).
 */
export function commitRoundExchange(
  core: ProveHostCore,
  state: RoundState,
  c: RoundExchangeCommit,
): RecordedRoundExchange {
  const seq = ++state.seq
  const exchangeId = c.recorderExchangeId ?? hostMintedExchangeId(core.runId, state, `x${seq}`)
  attributeCanaryMints(state.canaries, c.usedHandles, {
    ...personaInfoOf(core, c.persona),
    persona: c.persona,
    exchangeId,
    seq,
    status: c.status,
    ...(c.roleTag !== null ? { roleTag: c.roleTag } : {}),
  })
  const recorded = c.build({ exchangeId, seq })
  recordHostOrder(state, exchangeId, c.sentOrder, c.doneOrder)
  state.exchanges.push(recorded)
  const rotated = Object.keys(recorded.responseHeaders).some(k => k.toLowerCase() === 'set-cookie')
  if (rotated)
    for (const listener of [...(JAR_ROTATION_LISTENERS.get(state) ?? [])]) listener(recorded.origin)
  return recorded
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
 * arm inherits its probe hop's universe through `dialSource`; a settlement-time control resolves the round's.
 */
async function sendHostControl(
  core: ProveHostCore,
  state: RoundState,
  persona: string,
  req: ProveHttpRequest,
  jar: 'round' | RoundEphemeralJarClass,
  dialSource: HopDialSource,
): Promise<RecordedRoundExchange> {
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
    async () =>
      dispatchPreparedExchange(core, state, {
        ...(await prepareHop(
          core,
          state,
          persona,
          req,
          false,
          () => factorsOnlyPlaneOf(state, sender),
          dialSource,
        )),
        sessionKey,
      }),
    e => classifyTargetLoadStatus(e.status) === 'origin_down',
    () => core.onCounter?.('coding_prove.anon_control.origin_down_resend'),
  )
}

/** The universe whose CSRF warm-up a control reads: its probe hop's, else the round's current one. */
const surfaceDialOf = (state: RoundState, source: HopDialSource): HopDial =>
  source.kind === 'inherit' ? source.dial : activeDialOf(state.fork)

/**
 * The round's causal-arm send on `jar` (the round's own, or an ephemeral class: the credential-free `control` jar):
 * the arm's request under its host-owned role tag (failures surface to the sandwich).
 */
const hostArmDispatch =
  (
    core: ProveHostCore,
    state: RoundState,
    jar: 'round' | RoundEphemeralJarClass,
    dialSource: HopDialSource,
  ): ArmDispatch<CausalArm> =>
  arm => {
    const { role: _priorTag, ...request } = arm.request
    const tagged = arm.role === null ? request : { ...request, role: arm.role }
    return sendHostControl(core, state, arm.persona, tagged, jar, dialSource).catch(
      (err: unknown) => {
        const kind = err instanceof ProveHttpTransportError ? 'transport' : 'error'
        if (arm.persona === ANONYMOUS_PERSONA)
          core.onCounter?.(`coding_prove.anon_control_failed.${kind}`)
        throw err
      },
    )
  }

/**
 * An anonymous causal arm's send on the round's isolated `control` jar (C105): an unsafe arm's foreign anti-forgery
 * carriers (`withoutForeignAntiForgery`) are stripped once that jar holds the anonymous principal's own pair, so the
 * broker binds that pair and a token refusal is never credited as an anonymous denial.
 */
function hostAnonControlArmDispatch(
  core: ProveHostCore,
  state: RoundState,
  dialSource: HopDialSource,
): ArmDispatch<CausalArm> {
  const send = hostArmDispatch(core, state, 'control', dialSource)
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
 * The CONTROL_FIRST arm sends of a probe hop (`kovo.http` or a claimed page probe alike): persona arms (owner re-reads,
 * the third-tenant peer) on the round's own jar, where the personas' sessions live; the anonymous control on the
 * isolated `control` jar ({@link hostAnonControlArmDispatch}).
 */
export function hostControlFirstDispatch(
  core: ProveHostCore,
  state: RoundState,
  dialSource: HopDialSource,
): ControlFirstDispatch {
  return {
    round: hostArmDispatch(core, state, 'round', dialSource),
    control: hostAnonControlArmDispatch(core, state, dialSource),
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
): ArmDispatch<CausalArm> {
  const anon = hostAnonControlArmDispatch(core, state, dialSource)
  const persona = hostArmDispatch(core, state, personaJar, dialSource)
  return arm => (arm.persona === ANONYMOUS_PERSONA ? anon(arm) : persona(arm))
}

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
    sendHostControl(core, state, ANONYMOUS_PERSONA, req, jar, ROUND_DIAL),
  )
}

/**
 * The C105 isolated anonymous control of `src` (an HTTP exchange) under `plan`, its FIRST send (the control itself,
 * never a redirect closure or server-error anchor read) bound to the host-owned slot `role`: the anonymous replay a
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
    const tagged = first ? { ...req, role } : req
    first = false
    return sendHostControl(core, state, ANONYMOUS_PERSONA, tagged, jar, ROUND_DIAL)
  })
}

/** Host-stamped fact-log id header (the run transport's id of a `kovo.http` hop). */
const EXCHANGE_ID_HEADER = 'x-kovo-exchange-id'
