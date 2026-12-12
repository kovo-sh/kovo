/**
 * Pre-wire fence of a degraded persona ACCOUNT (every session of the persona: shared and isolated). A persona whose
 * session died unrecoverably — or whose account, previously authenticated in this run, fails its re-login — answers
 * every further request with a dead-credential 401 that a worker would misread as an authorization denial. The fence
 * refuses those sends before the wire with the typed `persona_degraded` reason instead.
 *
 * The fence is half-open on the keeper's soft-refresh interval (the same cadence custody re-probes / re-mints a
 * degraded persona on): once the interval since the last failed recovery elapsed, ONE send reaches the wire again; its
 * expiry re-arms the fence, its recovery (re-mint, re-probe, liveness heal) lifts it. Keys are `runKey\0handle`.
 */
import { PERSONA_SESSION_KEEPER_LIMITS } from '../../core/budgets/run-safety-budgets-auth.ts'

/** Typed broker denial reason of a send fenced on a degraded persona. */
export const PERSONA_DEGRADED_REASON = 'persona_degraded'

const accountKey = (runKey: string, handle: string) => `${runKey}\0${handle}`

export class PersonaDegradedFence {
  /** Accounts that answered a credential-dependent `2xx` in this run (any session of the persona). */
  private readonly authenticated = new Set<string>()
  /** Account -> `host.now()` of its latest failed recovery (the half-open clock). */
  private readonly fencedAt = new Map<string, number>()

  noteAuthenticated(x: { readonly runKey: string; readonly handle: string }): void {
    this.authenticated.add(accountKey(x.runKey, x.handle))
  }

  previouslyAuthenticated(x: { readonly runKey: string; readonly handle: string }): boolean {
    return this.authenticated.has(accountKey(x.runKey, x.handle))
  }

  /** (Re-)arm the fence at `now` (a confirmed degrade, or a failed recovery of an already degraded account). */
  arm(x: { readonly runKey: string; readonly handle: string }, now: number): void {
    this.fencedAt.set(accountKey(x.runKey, x.handle), now)
  }

  lift(x: { readonly runKey: string; readonly handle: string }): void {
    this.fencedAt.delete(accountKey(x.runKey, x.handle))
  }

  /** Pre-wire denial message of a send on the persona (`null` = admitted: not fenced, or the half-open probe slot). */
  denial(runKey: string, handle: string, now: number): string | null {
    const at = this.fencedAt.get(accountKey(runKey, handle))
    const interval = PERSONA_SESSION_KEEPER_LIMITS.minSoftRefreshIntervalMs
    if (at === undefined || now - at >= interval) return null
    return (
      `${PERSONA_DEGRADED_REASON}: persona "${handle}" is degraded (its previously authenticated session died and ` +
      'its re-login failed); this send was refused before the wire because its 401 would be a dead credential, NOT ' +
      'authorization evidence. Use another persona; the broker re-tries this persona once per refresh interval.'
    )
  }

  disposeRun(runKey: string): void {
    const prefix = `${runKey}\0`
    for (const key of [...this.authenticated])
      if (key.startsWith(prefix)) this.authenticated.delete(key)
    for (const key of [...this.fencedAt.keys()])
      if (key.startsWith(prefix)) this.fencedAt.delete(key)
  }
}
