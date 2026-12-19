/**
 * Pre-wire fence of a degraded persona ACCOUNT (every session of the persona: shared and isolated). A persona whose
 * session died unrecoverably — or whose account, previously authenticated in this run, fails its re-login — answers
 * every further request with a dead-credential 401 that a worker would misread as an authorization denial. The fence
 * refuses those sends before the wire with the typed `persona_degraded` reason instead.
 *
 * The fence is a pure read of the persona's lifecycle state (`persona-auth-lifecycle.ts`): only a `degraded` state
 * carries an armed-at time, so an authenticated persona is never fenced. It is half-open on the keeper's soft-refresh
 * interval (the same cadence custody re-probes / re-mints a degraded persona on): once the interval since the last
 * failed recovery elapsed, ONE send reaches the wire again; its expiry re-arms the fence, its recovery (re-mint,
 * re-probe, liveness heal) lifts it.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { PERSONA_SESSION_KEEPER_LIMITS } from '../../core/budgets/run-safety-budgets-auth.ts'
import type { PersonaAuthState } from './persona-auth-lifecycle.ts'

/** Typed broker denial reason of a send fenced on a degraded persona. */
export const PERSONA_DEGRADED_REASON = 'persona_degraded'

/** Pre-wire denial message of a send on the persona (`null` = admitted: not fenced, or the half-open probe slot). */
export function degradedFenceDenial(
  state: PersonaAuthState,
  handle: string,
  now: number,
): string | null {
  switch (state.kind) {
    case 'authenticated':
      return null
    case 'degraded': {
      const at = state.fencedAt
      const interval = PERSONA_SESSION_KEEPER_LIMITS.minSoftRefreshIntervalMs
      if (at === null || now - at >= interval) return null
      return (
        `${PERSONA_DEGRADED_REASON}: persona "${handle}" is degraded (its previously authenticated session died and ` +
        'its re-login failed); this send was refused before the wire because its 401 would be a dead credential, NOT ' +
        'authorization evidence. Use another persona; the broker re-tries this persona once per refresh interval.'
      )
    }
    default:
      return assertNever(state, 'PersonaAuthState')
  }
}
