/**
 * The persona directory of the run-wide prior-run projections (`layer: verify`): it reads the host's recorded sign-ins
 * and sends nothing, so a synchronous projector settlement may read it without importing the sending host core.
 */
import type { ProveHostCore } from './prove-host-core.ts'
import { hostPersonaIncarnationAt } from './prove-host-persona-sessions.ts'
import { personaInfoOf } from './prove-persona-info.ts'
import type { ProvePriorRunGrantPersonas } from './prove-prior-run-grants.ts'

/** The host persona directory the run-wide prior-run projections resolve each fact's tenant / role through. */
export function priorRunPersonasOf(core: ProveHostCore): ProvePriorRunGrantPersonas {
  return {
    personaInfoOf: (p, fact) => {
      // RSR-W0 P1 #6: an ended (tombstoned) or re-occupied host sign-in keeps the tenant of the incarnation that rode.
      const inc = fact && hostPersonaIncarnationAt(core.hostPersonaSessions, p, fact)
      return inc ? { tenant: inc.tenant, role: inc.role } : personaInfoOf(core, p)
    },
    onCounter: (name, delta) => core.onCounter?.(name, delta),
  }
}
