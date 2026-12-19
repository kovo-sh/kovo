/**
 * Persona-custody probe host (split from `persona-auth-custody.ts`): the liveness verdict of one persona GET, the
 * single-session concurrency classification, and the broker-bound custody host that issues liveness probes through the
 * full broker pipeline (no auto re-auth) and bounds re-mints by the caller signal plus the broker re-auth deadline.
 */
import {
  classifyForbiddenDrift,
  type KeeperRefreshTrigger,
  reauthErrorClass,
  type SessionExpiryReason,
} from '../auth/session-liveness.ts'
import { isSessionScopedEndRequest } from './session-destructive-vocabulary.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { BROKER_REAUTH_DEADLINE_MS } from '../../broker-session-isolation.ts'
import type { BrokerHttpRequest } from './broker-types.ts'

export type LivenessProbeOutcome = 'alive' | 'dead' | 'drifted' | 'inconclusive'

/**
 * Confirmed session death = the persona's known-2xx liveness template now answers 401 / 419 / 440. A `403` on a
 * `knownGood` route (the liveness template) is privilege drift (session alive, authority lost), never death.
 */
export function livenessProbeOutcome(status: number, knownGood: boolean): LivenessProbeOutcome {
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
 * First hop of one liveness GET (redirects are never followed, persona probe and anonymous control alike): its status
 * and, for a `3xx`, the `Location` target's `origin + pathname` (`null` when absent / unparsable / not a redirect).
 */
export type LivenessFirstHop = { readonly status: number; readonly redirect: string | null }

function firstHopOf(
  liveness: LivenessTemplate,
  res: { readonly status: number; readonly respHeaders: Record<string, string> },
): LivenessFirstHop {
  const { status } = res
  const location = Object.entries(res.respHeaders).find(
    ([k]) => k.toLowerCase() === 'location',
  )?.[1]
  const base = `${liveness.origin}${liveness.pathAndQuery}`
  if (status < 300 || status >= 400 || !location || !URL.canParse(location, base))
    return { status, redirect: null }
  const target = new URL(location, base)
  return { status, redirect: `${target.origin}${target.pathname}` }
}

/**
 * Persona liveness verdict of a first hop against the template's anonymous control: a redirect to the SAME target
 * with the same status as the control is the login redirect of a dead session (the persona answered as anonymous);
 * every other answer is {@link livenessProbeOutcome} on the known-good template.
 */
function firstHopOutcome(hop: LivenessFirstHop, control: LivenessFirstHop): LivenessProbeOutcome {
  const anonymousRedirect =
    hop.redirect !== null && hop.status === control.status && hop.redirect === control.redirect
  return anonymousRedirect ? 'dead' : livenessProbeOutcome(hop.status, true)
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
  now(): number
}

/** `probeClass` of a custody liveness probe (its own response never feeds the custody it is confirming). */
export const PERSONA_LIVENESS_PROBE_CLASS = 'session_liveness'

/**
 * Bind the custody host to one broker exchange: a liveness probe and its anonymous control are ONE first-hop `GET` of
 * the template through the full broker pipeline (`send`, no auto re-auth, redirects never followed), a failed persona
 * probe is a reported `inconclusive` verdict, and a re-mint is bounded by the caller signal plus the broker re-auth
 * deadline.
 */
export function createCustodyHost(io: {
  readonly personaHandle: string
  readonly request: Pick<BrokerHttpRequest, 'runId' | 'assignmentId' | 'scopeRevision'>
  /** Send through the full broker pipeline without auto re-auth; `headers` = candidate persona headers (or `null`). */
  send(
    probe: BrokerHttpRequest,
    headers: Record<string, string> | null,
  ): Promise<{ readonly status: number; readonly respHeaders: Record<string, string> }>
  registerSecret(label: string, value: string): void
  event: CustodyHost['event']
  readonly callerSignal: AbortSignal | undefined
  now(): number
}): CustodyHost {
  const { request } = io
  /** The ONE liveness GET of persona probe and anonymous control alike: first hop only, never re-authed. */
  const firstHop = async (
    liveness: LivenessTemplate,
    persona: { readonly headers: Record<string, string> | null } | null,
  ): Promise<LivenessFirstHop> => {
    const probe: BrokerHttpRequest = {
      origin: liveness.origin,
      method: 'GET',
      pathAndQuery: liveness.pathAndQuery,
      disableAutoReauth: true,
      followRedirects: false,
      probeClass: PERSONA_LIVENESS_PROBE_CLASS,
      ...(persona ? { personaHandle: io.personaHandle } : {}),
      ...(request.runId !== undefined ? { runId: request.runId } : {}),
      ...(request.assignmentId !== undefined ? { assignmentId: request.assignmentId } : {}),
      ...(request.scopeRevision !== undefined ? { scopeRevision: request.scopeRevision } : {}),
    }
    return firstHopOf(liveness, await io.send(probe, persona?.headers ?? null))
  }
  return {
    probe: async (liveness, headers, control) => {
      try {
        return firstHopOutcome(await firstHop(liveness, { headers }), control)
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
        return await firstHop(liveness, null)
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
    now: io.now,
  }
}

/**
 * Why a signed-out answer is the exchange's OWN doing (typed outcome of {@link exchangeSessionEnd}): the caller opted
 * this request into ending its session (`caller_revocation`, the attested `allowSessionDestructive` intent), or a
 * run-isolated session's hop the session shield admitted on the wire only as an end of that session itself
 * (`isolated_own_end`: `shouldBlockSessionDestructiveLogout` lets an isolated session-scoped end through without the
 * opt-in), or neither (`none`: the session ended under it). A response clearing the carried session cookie is NOT
 * self-end evidence: a server deletes a stale session cookie in the same signed-out answer that reports its own expiry,
 * so suppressing on it would leave the dead session unrefreshed, unfenced and silent.
 */
export type ExchangeSessionEnd = 'caller_revocation' | 'isolated_own_end' | 'none'

/** Classify whether this exchange ended its own session ({@link ExchangeSessionEnd}) from admission facts only. */
export function exchangeSessionEnd(x: {
  readonly callerRevocation: boolean
  readonly isolated: boolean
  readonly pathAndQuery: string
  readonly method: string
}): ExchangeSessionEnd {
  if (x.callerRevocation) return 'caller_revocation'
  return x.isolated && isSessionScopedEndRequest(x.pathAndQuery, x.method)
    ? 'isolated_own_end'
    : 'none'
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
  const signedOut = reason === 'login_redirect' || reason === 'clerk_signed_out'
  if (signedOut && selfEnded(ended)) return null
  return reason === 'rpc_login_redirect' || reason === 'spa_login_shell' ? 'soft200' : 'status'
}

function selfEnded(ended: ExchangeSessionEnd): boolean {
  switch (ended) {
    case 'caller_revocation':
    case 'isolated_own_end':
      return true
    case 'none':
      return false
    default:
      return assertNever(ended, 'ExchangeSessionEnd')
  }
}
