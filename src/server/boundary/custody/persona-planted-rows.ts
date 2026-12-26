/**
 * Host-attested DB-plant row handles of a persona (`plantedRows`, SWEEP2-PLANT-ROW-PK-CUSTODY): each names one of the
 * persona's registered `canaryMarkers` plus the lossless `PlantedRowCustody` (`{ table, pkCol, markerCol, pk, fkParents }`)
 * of the one row the lab `DbPlant` inserted it into (`kovo-db-plant --auto` -> persona bundle -> vault; a legacy
 * `{ table, pk }` handle stays readable). The binding ledger seals a custody row for the kernel as the
 * planted object's last-resort id (`planted_row_custody`). Not a secret (the markers are non-secret
 * custody needles), but persisted owner-only beside the credential like every persona sidecar.
 *
 * Persisted in a 0600 `<credential>.planted-rows` sidecar (`v: 2`; a `v: 1` sidecar holds legacy handles only). The reader fails closed on unsafe permissions or a malformed
 * file, and keeps only handles naming one of the persona's CURRENT markers (an edited marker list drops stale rows).
 */
import { chmodSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { z } from 'zod'
import { PERSONA_SIDECARS } from '../../core/ports/persona-sidecars.ts'
import { isCustodyPlantedRow, personaPlantedRow, type PersonaPlantedRow } from '../../../domain.ts'

/** Sidecar suffix appended to the persona credential path. */
export const PERSONA_PLANTED_ROWS_SUFFIX = PERSONA_SIDECARS.planted_rows.suffix

const sidecarSchema = z
  .object({ v: z.union([z.literal(1), z.literal(2)]), rows: z.array(personaPlantedRow) })
  .strict()
  .refine(
    f => f.v === 2 || f.rows.every(r => !isCustodyPlantedRow(r)),
    'v1 sidecar carries custody rows',
  )

const plantedRowsSchema = z.array(personaPlantedRow)

/** Indexes of custody-tagged raw entries (column custody `pkCol` present) that carry no sealed `ownerFkWalk`. */
const unattestedCustodyIndexes = (raw: unknown): number[] =>
  Array.isArray(raw)
    ? raw.flatMap((r: unknown, i) =>
        typeof r === 'object' && r !== null && 'pkCol' in r && !('ownerFkWalk' in r) ? [i] : [],
      )
    : []

/**
 * The ONE persona-file `plantedRows` validator (`--persona @bundle`, `--persona <handle>:<file>`, Oracle Upper-Bound
 * `personas.json`): absent => `[]`; otherwise every entry must be a schema-valid `personaPlantedRow` and the rows must
 * name DISTINCT markers of the persona's own `canaryMarkers`. A custody-tagged row (column custody present) must carry
 * the host-sealed owner-FK walk outcome (`ownerFkWalk`) and that outcome must be `owned`: an unattested custody row or
 * an `owner_fk_foreign` row is refused, never downgraded to a legacy handle. Anything else throws (issue paths only,
 * never values), so a forged or orphan handle can never reach the vault and attest a seed it did not plant.
 */
export function parsePersonaPlantedRows(
  raw: unknown,
  canaryMarkers: readonly string[],
): PersonaPlantedRow[] {
  if (raw === undefined) return []
  const unattested = unattestedCustodyIndexes(raw)
  if (unattested.length > 0)
    throw new Error(
      `plantedRows custody rows lack host-attested custody metadata (ownerFkWalk) at ${unattested.join(', ')}.`,
    )
  const parsed = plantedRowsSchema.safeParse(raw)
  if (!parsed.success) {
    const issues = parsed.error.issues.map(i => `${i.path.join('.') || '<root>'}: ${i.message}`)
    throw new Error(`plantedRows is invalid (${issues.join('; ')}).`)
  }
  const foreign = parsed.data.flatMap((r, i) =>
    isCustodyPlantedRow(r) && r.ownerFkWalk !== 'owned' ? [i] : [],
  )
  if (foreign.length > 0)
    throw new Error(
      `plantedRows custody rows are not owner-attested (ownerFkWalk) at ${foreign.join(', ')}.`,
    )
  const rowMarkers = parsed.data.map(r => r.plaintext)
  const markers = new Set(canaryMarkers)
  if (new Set(rowMarkers).size !== rowMarkers.length || rowMarkers.some(m => !markers.has(m)))
    throw new Error('plantedRows must name distinct canaryMarkers of the same persona.')
  return parsed.data
}

/** Persist the planted-row sidecar (owner-only). No-op for an empty list. */
export function writePersonaPlantedRowsFile(
  credentialPath: string,
  rows: readonly PersonaPlantedRow[],
): void {
  if (rows.length === 0) return
  const path = credentialPath + PERSONA_PLANTED_ROWS_SUFFIX
  writeFileSync(path, JSON.stringify({ v: 2, rows }), { mode: 0o600, flag: 'wx' })
  chmodSync(path, 0o600)
}

/** Read the planted-row sidecar (`[]` when absent), keeping only rows naming one of `markers` exactly once. */
export function readPersonaPlantedRowsFile(
  credentialPath: string,
  markers: readonly string[],
): PersonaPlantedRow[] {
  const path = credentialPath + PERSONA_PLANTED_ROWS_SUFFIX
  let stat: ReturnType<typeof statSync>
  try {
    stat = statSync(path)
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return []
    throw err
  }
  if ((stat.mode & 0o077) !== 0)
    throw new Error('Persona planted-row file must have owner-only permissions.')
  if (!stat.isFile()) throw new Error('Persona planted-row file is not a regular file.')
  let raw: unknown
  try {
    raw = JSON.parse(readFileSync(path, 'utf8'))
  } catch (err) {
    throw new Error(`Persona planted-row file is not valid JSON (${(err as Error).name}).`)
  }
  const parsed = sidecarSchema.safeParse(raw)
  if (!parsed.success) throw new Error('Persona planted-row file is malformed.')
  const current = new Set(markers)
  const named = parsed.data.rows.filter(r => current.has(r.plaintext))
  return named.filter(r => named.filter(o => o.plaintext === r.plaintext).length === 1)
}
