/**
 * Every address (template and exact query) that served any account of the run a `GET`, on its shared session or on a login
 * of its own. The liveness witnesses (`persona-ok-gets.ts`) cannot say so: they hold shared sessions only and give entries
 * up. This record gives none up; once full it says "served" of every address, so a missing entry never passes for proof.
 */
import { PERSONA_SESSION_KEEPER_LIMITS } from '../../core/budgets/run-safety-budgets-auth.ts'
import type { CustodyExchange } from './persona-auth-custody-types.ts'
import { livenessKey } from './persona-liveness-request.ts'

type Address = Pick<CustodyExchange, 'runKey' | 'template' | 'pathAndQuery'>

export class PersonaServedAddresses {
  /** Run key -> the addresses that served somebody. */
  readonly #byRun = new Map<string, Set<string>>()

  /** Read one `2xx` answer to an account's own credential. */
  note(x: Address & Pick<CustodyExchange, 'method'>): void {
    if (x.method.toUpperCase() !== 'GET') return
    const served = this.#byRun.get(x.runKey) ?? new Set<string>()
    this.#byRun.set(x.runKey, served)
    if (served.size < PERSONA_SESSION_KEEPER_LIMITS.maxTemplates)
      served.add(livenessKey(x.runKey, x))
  }

  /** Whether `x` served any account of its run, for all the host can tell. */
  servedAnyone(x: Address): boolean {
    const served = this.#byRun.get(x.runKey)
    if (served === undefined) return false
    return (
      served.size >= PERSONA_SESSION_KEEPER_LIMITS.maxTemplates ||
      served.has(livenessKey(x.runKey, x))
    )
  }

  disposeRun(runKey: string): void {
    this.#byRun.delete(runKey)
  }
}
