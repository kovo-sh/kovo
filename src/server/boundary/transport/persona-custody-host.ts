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
import { isLogoutPath } from './session-destructive-path.ts'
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

/** Broker capabilities the custody drives (probe through the full broker pipeline, redaction, events, clock). */
export interface CustodyHost {
  /** GET the liveness template as the persona: `headers` = candidate persona headers, `null` = its current ones. */
  probe(
    liveness: LivenessTemplate,
    headers: Record<string, string> | null,
  ): Promise<LivenessProbeOutcome>
  /**
   * Credential-free GET of the template (no persona, no redirect following): the anonymous control that keeps a
   * public route out of the liveness witnesses. Answers the status, `null` when the probe failed (reported).
   */
  probeAnonymous(liveness: LivenessTemplate): Promise<number | null>
  registerSecret(label: string, value: string): void
  event(kind: string, message: string, detail: Record<string, unknown>): void
  reauthSignal(): AbortSignal
  now(): number
}

/** `probeClass` of a custody liveness probe (its own response never feeds the custody it is confirming). */
export const PERSONA_LIVENESS_PROBE_CLASS = 'session_liveness'

/**
 * Bind the custody host to one broker exchange: a liveness probe is a persona `GET` of the template through the full
 * broker pipeline (`send`, no auto re-auth), a failed probe is a reported `inconclusive` verdict, and a re-mint is
 * bounded by the caller signal plus the broker re-auth deadline.
 */
export function createCustodyHost(io: {
  readonly personaHandle: string
  readonly request: Pick<BrokerHttpRequest, 'runId' | 'assignmentId' | 'scopeRevision'>
  /** Send through the full broker pipeline without auto re-auth; `headers` = candidate persona headers (or `null`). */
  send(
    probe: BrokerHttpRequest,
    headers: Record<string, string> | null,
  ): Promise<{ readonly status: number }>
  registerSecret(label: string, value: string): void
  event: CustodyHost['event']
  readonly callerSignal: AbortSignal | undefined
  now(): number
}): CustodyHost {
  const { request } = io
  const probeOf = (liveness: LivenessTemplate): BrokerHttpRequest => ({
    origin: liveness.origin,
    method: 'GET',
    pathAndQuery: liveness.pathAndQuery,
    disableAutoReauth: true,
    probeClass: PERSONA_LIVENESS_PROBE_CLASS,
    ...(request.runId !== undefined ? { runId: request.runId } : {}),
    ...(request.assignmentId !== undefined ? { assignmentId: request.assignmentId } : {}),
    ...(request.scopeRevision !== undefined ? { scopeRevision: request.scopeRevision } : {}),
  })
  return {
    probe: async (liveness, headers) => {
      const probe: BrokerHttpRequest = { ...probeOf(liveness), personaHandle: io.personaHandle }
      try {
        return livenessProbeOutcome((await io.send(probe, headers)).status, true)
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
        return (await io.send({ ...probeOf(liveness), followRedirects: false }, null)).status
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
 * Keeper trigger of a session-expiry signal: a request-context soft-200 RPC expiry (`soft200`), a status / redirect /
 * envelope expiry (`status`), or `null` for a login redirect answered by a logout route (no refresh applies).
 */
export function sessionExpiryTrigger(
  reason: SessionExpiryReason | null,
  pathname: string,
): KeeperRefreshTrigger | null {
  if ((reason === 'login_redirect' || reason === 'clerk_signed_out') && isLogoutPath(pathname))
    return null
  return reason === 'rpc_login_redirect' || reason === 'spa_login_shell' ? 'soft200' : 'status'
}
