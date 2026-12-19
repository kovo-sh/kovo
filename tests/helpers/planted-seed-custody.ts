/**
 * Planted-seed custody fixtures: grant seed markers bind as `victim_seed` only under host `DbPlant` custody
 * (`OriginProvenance` `db_plant_custody`), so a fixture persona that owns a seed marker also carries its attested
 * planted-row handle. The synthetic `{ table, pk }` never appears in any fixture URL, so the kernel's planted-pk
 * fallback stays inert and only the origin custody gate changes.
 */
import { createHash } from 'node:crypto'
import type { PersonaPlantedRow } from '../../src/domain.ts'
import type { OriginProvenance } from '../../src/server/verify/coding-prove/prove-db-plant-binding.ts'

/** The synthetic planted table of custody fixtures (never a fixture route segment). */
export const CUSTODY_FIXTURE_TABLE = 'kovo_fixture_planted_rows'

/** The synthetic pk of a marker's planted row (a digest, so co-owners agree; never a fixture path segment). */
export const custodyPkOf = (marker: string): string =>
  `kovo-fixture-pk-${createHash('sha256').update(marker).digest('hex').slice(0, 12)}`

/** One sealed custody row handle per distinct marker (a legacy `{ table, pk }` handle never attests custody). */
export function custodySeedRowsOf(markers: readonly string[]): PersonaPlantedRow[] {
  return [...new Set(markers)].map(plaintext => ({
    plaintext,
    table: CUSTODY_FIXTURE_TABLE,
    pkCol: 'id',
    markerCol: 'marker',
    pk: custodyPkOf(plaintext),
    fkParents: [],
    ownerFkWalk: 'owned',
  }))
}

/** `seedMarkers` + their custody `seedRows` for a `CodingProvePersonaInfo` fixture (empty markers: neither). */
export function custodySeedsOf(markers: readonly string[]): {
  readonly seedMarkers: string[]
  readonly seedRows: PersonaPlantedRow[]
} {
  return { seedMarkers: [...markers], seedRows: custodySeedRowsOf(markers) }
}

/** A `db_plant_custody` origin on the synthetic custody table. */
export const custodyOrigin = (pk = 'kovo-fixture-pk-0'): OriginProvenance => ({
  kind: 'db_plant_custody',
  row: { table: CUSTODY_FIXTURE_TABLE, pk },
})
