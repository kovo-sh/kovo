/**
 * Whether a redirect no known login page explains is the bounce of a dead session (`unattributed_redirect`,
 * `session-liveness.ts`). Only a `GET` template the persona was already answered `2xx` on is asked again, and only its
 * anonymous control decides: a persona sent exactly where a signed-out visitor is sent answered as one. An app redirect of
 * a live session goes elsewhere (or the page answers `2xx` again), so no path is ever read as a login page.
 */
import { PERSONA_SESSION_KEEPER_LIMITS } from '../../core/budgets/run-safety-budgets-auth.ts'
import type { SessionExpirySignal } from '../auth/session-liveness.ts'
import type { CustodyExchange } from './persona-auth-custody-types.ts'
import { vaultCarried } from './persona-caller-carrier.ts'
import type { CustodyHost, LivenessTemplate } from './persona-custody-host.ts'
import type { PersonaLivenessGate } from './persona-liveness-gate.ts'
import { livenessKey, sameLivenessRequest } from './persona-liveness-request.ts'

/** The custody's stores this reads (`livenessKey` keys for `okGets`). */
interface RedirectAttributionStores {
  readonly gate: PersonaLivenessGate
  readonly okGets: Pick<Map<string, LivenessTemplate>, 'get' | 'delete' | typeof Symbol.iterator>
  /** Shared with the death confirmation, so a persona just proven alive is not probed again on every redirect. */
  readonly lastAliveProbeAt: Map<string, number>
}

/** `signal` with an unattributed redirect settled: an expiry when the persona was bounced like a signed-out visitor. */
export async function settleUnattributedRedirect(
  s: RedirectAttributionStores,
  x: CustodyExchange,
  signal: SessionExpirySignal,
  host: CustodyHost,
): Promise<SessionExpirySignal> {
  if (signal.expired || signal.inconclusive !== 'unattributed_redirect') return signal
  const pk = x.personaKey
  // The exact request when it was answered before, else the newest other query of its template not known public.
  const known =
    s.okGets.get(livenessKey(pk, x)) ??
    [...s.okGets].findLast(
      ([key, t]) =>
        key.startsWith(`${pk}\0`) && t.template === x.template && !s.gate.isPublic(pk, t),
    )?.[1]
  if (x.method.toUpperCase() !== 'GET' || known === undefined || !vaultCarried(x)) return signal
  const last = s.lastAliveProbeAt.get(x.personaKey)
  const interval = PERSONA_SESSION_KEEPER_LIMITS.minSoftRefreshIntervalMs
  if (last !== undefined && host.now() - last < interval) return signal
  const verdict = await s.gate.probe(x, known, null, host)
  if (verdict === 'alive') s.lastAliveProbeAt.set(x.personaKey, host.now())
  // A stored sibling query that answered dead is no witness any more; `x` itself is dropped by the recovery.
  if (verdict === 'dead' && !sameLivenessRequest(known, x)) s.okGets.delete(livenessKey(pk, known))
  return verdict === 'dead'
    ? { expired: true, reason: 'login_redirect', redirectTarget: signal.redirectTarget }
    : signal
}
