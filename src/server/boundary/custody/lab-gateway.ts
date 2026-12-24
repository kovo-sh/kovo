/**
 * A local-lab project's API gateway (`domain/lab-gateway.ts`), registered by `kovo lab boot` and read by the sign-in browser.
 *
 * - Registration: only a local-lab project has one, on an origin that is already the project's own.
 * - Reading: a project that is not local-lab never has one, whatever its row holds.
 */
import type { z } from 'zod'
import type { LabGateway, LabPublicHeader, registerLabGatewaySchema } from '../../../domain.ts'
import type { BoundaryStore as Store } from '../../core/ports/boundary-storage.ts'

/** `kovo lab boot`: replace the project's gateway. */
export function registerLabGateway(
  storage: Store,
  input: z.output<typeof registerLabGatewaySchema>,
): { id: string; kind: LabGateway['kind'] } {
  return storage.operate(input, () => {
    const project = storage.project(input.projectId)
    if (project.environment !== 'local-lab')
      throw new Error(
        'Only a local-lab project (the project kovo lab boot registers) has a lab gateway.',
      )
    const gateway: LabGateway = input.gateway
    if (gateway.kind === 'gateway') {
      const own = storage.boundaryRows
        .projectAssetOrigins(project.id)
        .some(asset => !asset.thirdParty && asset.origin === gateway.origin)
      if (!own)
        throw new Error(
          `The lab gateway ${gateway.origin} is not one of the project's own origins.`,
        )
    }
    storage.boundaryRows.setProjectLabGateway(project.id, gateway)
    storage.event(null, 'project.lab_gateway_registered', 'Lab API gateway registered.', {
      projectId: project.id,
      origin: gateway.kind === 'gateway' ? gateway.origin : null,
    })
    return { id: project.id, kind: gateway.kind }
  })
}

/** The headers any signed-out visitor of the project's lab sends, each on the gateway's origin alone. */
export function projectLabPublicHeaders(storage: Store, projectId: string): LabPublicHeader[] {
  if (storage.project(projectId).environment !== 'local-lab') return []
  const gateway = storage.boundaryRows.projectLabGateway(projectId)
  if (gateway.kind === 'none') return []
  const { origin, publicHeaders } = gateway
  return publicHeaders.map(({ name, value }) => ({ origin, name, value }))
}
