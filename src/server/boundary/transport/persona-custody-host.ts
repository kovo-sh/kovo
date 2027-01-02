/**
 * Persona-custody probe host (split from `persona-auth-custody.ts`): the liveness verdict of one persona GET, the
 * single-session concurrency classification, and the broker-bound custody host that issues liveness probes through the
 * full broker pipeline (no auto re-auth) and bounds re-mints by the caller signal plus the broker re-auth deadline.
 */
import {
  calibrationForRequest,
  classifyAuthState,
  classifyForbiddenDrift,
  type KeeperRefreshTrigger,
  reauthErrorClass,
  type SessionExpiryReason,
} from '../auth/session-liveness.ts'
import { loginTargetsOf } from '../../../domain.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { immediateRefreshTargetOf } from '../../core/http/html-refresh.ts'
import { BROKER_REAUTH_DEADLINE_MS } from '../../broker-session-isolation.ts'
import type { ResolvedPersona } from '../custody/vault-types.ts'
import { capturedBodyText, type CapturedResponseBody } from './broker-response-custody.ts'
import type { BrokerHttpRequest } from './broker-types.ts'
import { HostRequest, type HostRequestTerms } from './broker-host-request.ts'

/**
 * `as_signed_out`: the page refused the persona with the same plain status as a signed-out caller (403 / 404 / 500 ...).
 * A dead session reads so on a page that hides from signed-out callers, and a live one on a page deleted or failing for
 * everyone: it proves neither.
 */
export type LivenessProbeOutcome = 'alive' | 'dead' | 'drifted' | 'as_signed_out' | 'inconclusive'

/**
 * Confirmed session death = the persona's known-2xx liveness template now answers 401 / 419 / 440, or ANY answer
 * the shared session classifier (`classifyAuthState`, `session-liveness.ts`) judged expired (`expiry`: a login
 * redirect, a soft-200 login shell / RPC login redirect, a `403` with an `invalid_token` Bearer challenge): a soft-200 expiry is never
 * `alive`. A plain `403` on a `knownGood` route (the liveness template) is privilege drift (session alive, authority
 * lost), never death.
 */
export function livenessProbeOutcome(
  status: number,
  knownGood: boolean,
  expiry: SessionExpiryReason | null,
): LivenessProbeOutcome {
  if (expiry !== null) return 'dead'
  if (status >= 200 && status < 300) return 'alive'
  if (status === 401 || status === 419 || status === 440) return 'dead'
  const drift = classifyForbiddenDrift({ status, priorSuccess: knownGood, anonymousStatus: null })
  return drift === 'privilege_drift' ? 'drifted' : 'inconclusive'
}

/**
 * Single-session concurrency of a persona, classified by ONE liveness GET of its shared session right after an
 * isolated sibling re-mint: the shared session dying means each login evicts the previous one (ping-pong eviction).
 */
export type SessionConcurrencyMode =
  | { readonly kind: 'unknown' }
  | { readonly kind: 'concurrent'; readonly probedAt: number }
  | { readonly kind: 'single_session'; readonly probedAt: number }

export function classifySessionConcurrency(
  sharedAfterSiblingMint: LivenessProbeOutcome,
  probedAt: number,
): SessionConcurrencyMode {
  switch (sharedAfterSiblingMint) {
    case 'alive':
      return { kind: 'concurrent', probedAt }
    case 'dead':
      return { kind: 'single_session', probedAt }
    case 'drifted':
    case 'as_signed_out':
    case 'inconclusive':
      return { kind: 'unknown' }
    default: {
      const unhandled: never = sharedAfterSiblingMint
      throw new Error(`unhandled liveness outcome ${String(unhandled)}`)
    }
  }
}

export type LivenessTemplate = {
  readonly origin: string
  readonly pathAndQuery: string
  readonly template: string
}

/**
 * First hop of one liveness GET (redirects are never followed, persona probe and anonymous control alike): its status,
 * where it navigates (`null` when nowhere else, or unparsable), and the shared session classifier's expiry reason of the
 * hop (`null` = not expired), so a probe judges exactly as the broker judges the persona's ordinary exchanges. The
 * navigation of a `3xx` is its `Location` target's `origin + pathname`; of a `2xx`, its immediate refresh target with the
 * query kept (`/index.php?q=home` and `/index.php?q=login` are two pages of one script).
 */
export type LivenessFirstHop = {
  readonly status: number
  readonly redirect: string | null
  readonly expiry: SessionExpiryReason | null
}

/** The wire answer of one liveness GET the custody host reads: its capture already says whole or cut. */
interface LivenessProbeResponse {
  readonly status: number
  readonly respHeaders: Record<string, string>
  readonly captured: CapturedResponseBody
}

/**
 * One first hop, classified by `classifyAuthState` with the persona's login URL + liveness calibration. `wireHeaders`
 * is the broker's host-only pre-redaction capture: the projected `respHeaders` scrub `WWW-Authenticate`, so an RFC 6750
 * challenge is only readable there.
 */
function firstHopOf(
  liveness: LivenessTemplate,
  persona: ResolvedPersona | undefined,
  res: LivenessProbeResponse,
  wireHeaders: Record<string, string>,
): LivenessFirstHop {
  const { status } = res
  const location = Object.entries(res.respHeaders).find(
    ([k]) => k.toLowerCase() === 'location',
  )?.[1]
  const base = `${liveness.origin}${liveness.pathAndQuery}`
  const url = new URL(base)
  // A broker-cut body is incomplete evidence (fail closed): the classifier never reads a prefix as a whole shell.
  const verdict = classifyAuthState({
    ...calibrationForRequest(persona?.livenessCalibration, 'GET', url, liveness.pathAndQuery),
    ...{ status, headers: wireHeaders, body: capturedBodyText(res.captured) },
    bodyIncomplete: res.captured.kind === 'truncated',
    requestOrigin: liveness.origin,
    ...loginTargetsOf(persona?.loginConfig),
    request: { method: 'GET', pathAndQuery: liveness.pathAndQuery },
  })
  const expiry = verdict.status === 'dead' ? verdict.reason : null
  if (status >= 200 && status < 300) {
    const body = res.captured.kind === 'truncated' ? null : capturedBodyText(res.captured)
    const refresh = URL.parse(immediateRefreshTargetOf(wireHeaders, body) ?? '', base)
    const navigates = refresh?.protocol === 'http:' || refresh?.protocol === 'https:'
    const to = navigates ? `${refresh.origin}${refresh.pathname}${refresh.search}` : null
    return {
      status,
      redirect: to === `${url.origin}${url.pathname}${url.search}` ? null : to,
      expiry,
    }
  }
  if (status < 300 || status >= 400 || !location || !URL.canParse(location, base))
    return { status, redirect: null, expiry }
  const target = new URL(location, base)
  return { status, redirect: `${target.origin}${target.pathname}`, expiry }
}

/**
 * Persona liveness verdict of a first hop against the template's anonymous control: a redirect to the SAME target
 * with the same status as the control is the login redirect of a dead session (the persona answered as anonymous);
 * a `2xx` that refreshes to another target proves neither (`inconclusive`, as a `3xx` elsewhere); every other answer is
 * {@link livenessProbeOutcome} on the known-good template (classified expiry included), except that a refusal which is
 * no expiry by itself and equals the control's is `as_signed_out`.
 */
function firstHopOutcome(hop: LivenessFirstHop, control: LivenessFirstHop): LivenessProbeOutcome {
  const asControl = hop.status === control.status && hop.redirect === control.redirect
  if (asControl && hop.redirect !== null) return 'dead'
  const outcome = livenessProbeOutcome(hop.status, true, hop.expiry)
  if (outcome === 'alive') return hop.redirect !== null ? 'inconclusive' : 'alive'
  return asControl && outcome !== 'dead' ? 'as_signed_out' : outcome
}

/** Broker capabilities the custody drives (probe through the full broker pipeline, redaction, events, clock). */
export interface CustodyHost {
  /**
   * First-hop GET of the liveness template as the persona (`headers` = candidate persona headers, `null` = its current
   * ones), judged against the template's anonymous `control` ({@link firstHopOutcome}).
   */
  probe(
    liveness: LivenessTemplate,
    headers: Record<string, string> | null,
    control: LivenessFirstHop,
  ): Promise<LivenessProbeOutcome>
  /**
   * Credential-free first-hop GET of the template (same redirect policy as {@link probe}): the anonymous control that
   * keeps a public route out of the liveness witnesses. `null` when the probe failed (reported).
   */
  probeAnonymous(liveness: LivenessTemplate): Promise<LivenessFirstHop | null>
  registerSecret(label: string, value: string): void
  event(kind: string, message: string, detail: Record<string, unknown>): void
  reauthSignal(): AbortSignal
  /** The caller gave up on the exchange: a probe failing from now on says nothing about the app. */
  callerAborted(): boolean
  now(): number
}

/** `probeClass` of a custody liveness probe (its own response never feeds the custody it is confirming). */
export const PERSONA_LIVENESS_PROBE_CLASS = 'session_liveness'

/** A liveness read is no part of its request's round. On that request's origin it enters the hold the request is in. */
export const LIVENESS_TERMS: HostRequestTerms = {
  ...{ round: 'none', lane: 'none', hold: 'its_hold_on_its_origin', time: 'default' },
}

/** A read that settles its request's own answer: it enters the hold that request is in, and has as long. */
export const ANSWER_READ_TERMS: HostRequestTerms = {
  ...{ round: 'none', lane: 'none', hold: 'its_hold', time: 'its_time' },
}

/** What a host read of one broker exchange is sent with (`CustodyHost`, `BrokerH1ExchangeBase.askCredentialPlace`). */
export interface HostReadIo {
  readonly personaHandle: string
  /** The grant persona (login URL + liveness calibration of the first-hop classifier; `undefined` = none). */
  readonly persona: ResolvedPersona | undefined
  /** The request the read is sent for, and what it takes from there. */
  readonly request: BrokerHttpRequest
  readonly terms: HostRequestTerms
  /** Send through the full broker pipeline without auto re-auth. */
  send(probe: BrokerHttpRequest): Promise<LivenessProbeResponse>
}

/** The ONE host `GET` of a page, as the persona or signed out: first hop only, never re-authed. `hopOf` reads its answer. */
export function firstHopRead(
  { personaHandle, persona, request, terms }: Omit<HostReadIo, 'send'>,
  liveness: LivenessTemplate,
  as: 'persona' | 'signed_out',
): {
  readonly probe: HostRequest
  readonly hopOf: (res: LivenessProbeResponse) => LivenessFirstHop
} {
  const wire: { headers: Record<string, string> | null } = { headers: null }
  const probe = HostRequest.for({
    ...{ sentFor: request, ...terms },
    own: {
      ...{ origin: liveness.origin, method: 'GET', pathAndQuery: liveness.pathAndQuery },
      ...{ disableAutoReauth: true, followRedirects: false },
      probeClass: PERSONA_LIVENESS_PROBE_CLASS,
      onRawResponse: raw => {
        wire.headers = raw.headers
      },
      ...(as === 'persona' ? { personaHandle } : {}),
    },
  })
  const hopOf = (res: LivenessProbeResponse) =>
    firstHopOf(liveness, persona, res, wire.headers ?? res.respHeaders)
  return { probe, hopOf }
}

/** {@link firstHopRead}, sent. */
export async function readFirstHop(
  { send, ...io }: HostReadIo,
  liveness: LivenessTemplate,
  as: 'persona' | 'signed_out',
): Promise<LivenessFirstHop> {
  const { probe, hopOf } = firstHopRead(io, liveness, as)
  return hopOf(await send(probe.request))
}

/**
 * Bind the custody host to one broker exchange: a liveness probe and its anonymous control are ONE first-hop `GET` of
 * the template through the full broker pipeline (`send`, no auto re-auth, redirects never followed), a failed persona
 * probe is a reported `inconclusive` verdict, and a re-mint is bounded by the caller signal plus the broker re-auth
 * deadline. Concurrent probes take their rate slots in the order they were asked, so a walk the caller cuts short has
 * asked its first witnesses.
 */
export function createCustodyHost(
  host: Omit<HostReadIo, 'send' | 'terms'> & {
    /** Send through the full broker pipeline without auto re-auth; `headers` = candidate persona headers (or `null`). */
    send(
      probe: BrokerHttpRequest,
      headers: Record<string, string> | null,
    ): Promise<LivenessProbeResponse>
    registerSecret(label: string, value: string): void
    event: CustodyHost['event']
    readonly callerSignal: AbortSignal | undefined
    now(): number
  },
): CustodyHost {
  const io = { ...host, terms: LIVENESS_TERMS }
  let lastTurn: Promise<void> = Promise.resolve()
  const sendInTurn = async (probe: BrokerHttpRequest, headers: Record<string, string> | null) => {
    const { promise, resolve } = Promise.withResolvers<void>()
    const before = lastTurn
    lastTurn = promise
    try {
      return await io.send({ ...probe, slotTurn: { before, taken: resolve } }, headers)
    } finally {
      resolve()
    }
  }
  return {
    probe: async (liveness, headers, control) => {
      try {
        const as = { ...io, send: (probe: BrokerHttpRequest) => sendInTurn(probe, headers) }
        return firstHopOutcome(await readFirstHop(as, liveness, 'persona'), control)
      } catch (err) {
        io.event(
          'broker.persona_liveness_probe_failed',
          'Persona liveness probe failed; verdict inconclusive.',
          {
            persona: io.personaHandle,
            errorClass: reauthErrorClass(err),
          },
        )
        return 'inconclusive'
      }
    },
    probeAnonymous: async liveness => {
      try {
        const as = { ...io, send: (probe: BrokerHttpRequest) => sendInTurn(probe, null) }
        return await readFirstHop(as, liveness, 'signed_out')
      } catch (err) {
        io.event(
          'broker.persona_liveness_anonymous_probe_failed',
          'Persona liveness anonymous control failed; witness untrusted.',
          { persona: io.personaHandle, errorClass: reauthErrorClass(err) },
        )
        return null
      }
    },
    registerSecret: io.registerSecret,
    event: io.event,
    reauthSignal: () => {
      const deadline = AbortSignal.timeout(BROKER_REAUTH_DEADLINE_MS)
      return io.callerSignal ? AbortSignal.any([io.callerSignal, deadline]) : deadline
    },
    callerAborted: () => io.callerSignal?.aborted ?? false,
    now: io.now,
  }
}

/**
 * Why a signed-out answer is the exchange's OWN doing (typed outcome of {@link exchangeSessionEnd}): the caller opted
 * this request into ending its session (`caller_revocation`, the attested `allowSessionDestructive` intent), or not
 * (`none`: the session ended under it, whatever route it hit: a rotatable round lease re-mints, a shared persona
 * re-auths and its cookie-kill route is quarantined). A response clearing the carried session cookie is NOT self-end
 * evidence: a server deletes a stale session cookie in the same signed-out answer that reports its own expiry, so
 * suppressing on it would leave the dead session unrefreshed, unfenced and silent.
 */
export type ExchangeSessionEnd = 'caller_revocation' | 'none'

/** Classify whether this exchange ended its own session ({@link ExchangeSessionEnd}) from admission facts only. */
export function exchangeSessionEnd(x: { readonly callerRevocation: boolean }): ExchangeSessionEnd {
  return x.callerRevocation ? 'caller_revocation' : 'none'
}

/**
 * Keeper trigger of a session-expiry signal: a request-context soft-200 RPC expiry (`soft200`), a status / redirect /
 * envelope expiry (`status`), or `null` for a signed-out answer the exchange caused itself (`ended`, the typed
 * {@link exchangeSessionEnd} outcome), so no refresh applies.
 */
export function sessionExpiryTrigger(
  reason: SessionExpiryReason | null,
  ended: ExchangeSessionEnd,
): KeeperRefreshTrigger | null {
  if (reason === 'login_redirect' && selfEnded(ended)) return null
  return reason === 'rpc_login_redirect' || reason === 'spa_login_shell' ? 'soft200' : 'status'
}

function selfEnded(ended: ExchangeSessionEnd): boolean {
  switch (ended) {
    case 'caller_revocation':
      return true
    case 'none':
      return false
    default:
      return assertNever(ended, 'ExchangeSessionEnd')
  }
}
