/**
 * The billing state `kovo persona subscribe` records on a lab persona (`PersonaEntitlement`): which of the project's
 * test accounts is the paying one, so account coverage can tell a paid account from a free one. Local-lab projects
 * only: Kovo never subscribes an account of a live app.
 */
import { isLabProject } from '../../../domain/project-inputs.ts'
import type { z } from 'zod'
import type { recordPersonaEntitlementSchema } from '../../../domain.ts'
import type { BoundaryStore as Store } from '../../core/ports/boundary-storage.ts'

/** Record (or replace) one persona's billing state. */
export function recordPersonaEntitlement(
  storage: Store,
  input: z.output<typeof recordPersonaEntitlementSchema>,
): { id: string; handle: string } {
  return storage.operate(input, () => {
    const project = storage.project(input.projectId)
    if (!isLabProject(project)) {
      throw new Error(
        'Only an account of a local-lab project (the project kovo lab boot registers) has a recorded subscription.',
      )
    }
    const persona = storage.boundaryRows.findProjectPersona(project.id, input.personaId)
    if (persona === undefined) throw new Error('Persona not found.')
    storage.boundaryRows.updateProjectPersona(project.id, persona.id, {
      entitlement: input.entitlement,
    })
    storage.event(
      null,
      'persona.entitlement_recorded',
      `Recorded the lab subscription of persona ${persona.handle}.`,
      {
        projectId: project.id,
        personaId: persona.id,
        price: input.entitlement.price,
        status: input.entitlement.status,
        webhooks: input.entitlement.webhooks,
      },
    )
    return { id: persona.id, handle: persona.handle }
  })
}
