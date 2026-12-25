/**
 * Production `Execution` run persona custody (parity with the in-process engine cell seam): ONE
 * `RunPersonaCustodyBinding` per run binds the run's shared persona custody to the persona session pool, so an adopted
 * credential (rotation escrow / re-mint) rotates the pool entry every worker clone reads, a persona `2xx` proves the
 * generation it carried (`noteSuccess` resets the refresh-failure streak a re-auth charged), and every pool renewal
 * (periodic timer included) heals the custody and clears the run's stale session jars.
 *
 * The binding carries NO run-bound `PersonaReauth`: a production persona re-authenticates through the ONE broker-wide
 * re-auth handler (`compose-app.ts` `wireOwnedBroker` -> `PersonaAuthManager.requestReauthOutcome`); a persona the
 * handler cannot refresh settles `unconfigured`, which the sentinel already maps to `static_unrecoverable`. A run-bound
 * ADT here would bypass that handler (a second re-auth path).
 */
import type { PersonaSessionPool } from '../boundary/auth/persona-auth-pool.ts'
import type { RequestBroker } from '../boundary/transport/broker.ts'
import type { PersonaReauth } from '../boundary/transport/persona-auth-custody.ts'

/** Run id -> unbind of that run's custody binding; released with the run's broker state (`cleanupRunState`). */
export class ExecutionPersonaCustody {
  private readonly unbinds = new Map<string, () => void>()
  private readonly broker: Pick<RequestBroker, 'bindRunPersonaCustody'>
  private readonly pool: PersonaSessionPool

  constructor(broker: Pick<RequestBroker, 'bindRunPersonaCustody'>, pool: PersonaSessionPool) {
    this.broker = broker
    this.pool = pool
  }

  /** Bind `runId`'s custody once (idempotent: every grant / session start of the run shares one binding). */
  bind(runId: string): void {
    if (this.unbinds.has(runId)) return
    // No run-bound `PersonaReauth`: every persona re-auths through the broker-wide handler (one path).
    const binding = { reauth: new Map<string, PersonaReauth>(), pool: this.pool }
    this.unbinds.set(runId, this.broker.bindRunPersonaCustody(runId, binding))
  }

  /** Unbind `runId` (a no-op when unbound); the broker's `disposeRun` drops the rest of its custody state. */
  release(runId: string): void {
    this.unbinds.get(runId)?.()
    this.unbinds.delete(runId)
  }
}
