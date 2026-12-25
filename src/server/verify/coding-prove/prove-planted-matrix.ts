/**
 * Planted-row visibility of a persona (`layer: verify`): the owner-exclusive grant seed markers it holds, and how many
 * of them sealed host `db_plant_custody` attests. A read of the persona roster only: nothing is sent or judged.
 */
import { norm } from '../inline/live-tenancy-baseline-helpers.ts'
import {
  originProvenanceOf,
  plantedRowSlotOf,
  type PlantedSeedMarker,
} from './prove-db-plant-binding.ts'
import type { CodingProvePersonaInfo } from './prove-host-core.ts'

/** The owner's planted markers: its grant seed markers registered by its own tenant only (owner-exclusive). */
export function ownerPlantedMarkers(
  personas: readonly CodingProvePersonaInfo[],
  ownerId: string,
): readonly PlantedSeedMarker[] {
  const owner = personas.find(p => p.id === ownerId)
  if (!owner?.authenticated || !owner.tenant) return []
  const ownerTenant = norm(owner.tenant)
  return [...new Set(owner.seedMarkers ?? [])].flatMap(plaintext => {
    const holders = personas.filter(p => p.authenticated && p.seedMarkers?.includes(plaintext))
    if (holders.some(p => norm(p.tenant) !== ownerTenant)) return []
    const ownerPersonaIds = new Set(holders.map(p => norm(p.id)))
    const origin = originProvenanceOf(plantedRowSlotOf(holders, plaintext))
    return [{ plaintext, ownerTenant, ownerPersonaIds, origin }]
  })
}

/**
 * Non-secret planted-row visibility of `p` (`SandboxPersonaView.plantedRowCount`): how many
 * owner-exclusive seed markers it holds under sealed host `db_plant_custody`. A count only: never a plaintext, table or pk.
 */
export function plantedRowCountOf(
  roster: Iterable<CodingProvePersonaInfo>,
  p: CodingProvePersonaInfo,
): number {
  const all = [...roster]
  const personas = all.some(x => x.id === p.id) ? all : [...all, p]
  return ownerPlantedMarkers(personas, p.id).filter(m => m.origin.kind === 'db_plant_custody')
    .length
}
