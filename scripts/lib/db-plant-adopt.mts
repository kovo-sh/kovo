/**
 * `kovo-db-plant --auto --adopt-markers <file.json>`: the operator file of pre-existing seed markers to attest as
 * host DB custody (`runLabSeedAdoption`), and its secret-free report. File shape (operator-owned lab fixture):
 *   { "markers": [ { "persona": "<bundle handle>", "plaintext": "<kovo_tc_ marker already in the lab DB>",
 *       "ownerReadback"?: "/<route showing one object to its owner>/{pk}" } ] }
 * `ownerReadback` only narrows a marker several owned rows hold (`row_ambiguous`): the owner GETs it per candidate row
 * and the ONE candidate whose `2xx` answer carries the marker is adopted (`db-plant-owner-readback.mts`).
 * The plaintext is only ever a lookup value: the host emits a `plantedRows` entry for it only after the live lab DB
 * proved the row, its column and its owner. Reports carry row handles and typed refusals, never the marker; refusals
 * are counted per reason and per (reason, located table) (`refusalsByTableReason`) so a scorecard names the tables.
 */
import { readFileSync } from 'node:fs'
import { z } from 'zod'
import type { PersonaPlantedRow } from '../../src/domain/persona.ts'
import type {
  LabSeedAdoptionOutcome,
  LabSeedAdoptionRequest,
} from '../../src/server/runtime/lab/lab-db-seed-adoption.ts'
import { redact } from '../../src/server/redact.ts'

/** `ownerReadback`: an origin-relative path holding exactly one `{pk}` slot (the candidate row's primary key). */
const OwnerReadback = z
  .string()
  .refine(p => p.startsWith('/') && !p.startsWith('//') && p.split('{pk}').length === 2, {
    message: 'ownerReadback must be an origin-relative path ("/...") holding exactly one {pk} slot',
  })

const AdoptFile = z
  .object({
    markers: z
      .array(
        z
          .object({
            persona: z.string().min(1),
            plaintext: z.string().min(1),
            ownerReadback: OwnerReadback.optional(),
          })
          .strict(),
      )
      .min(1),
  })
  .strict()

/** One operator marker: the adoption request plus its declared owner readback route (`null`: none declared). */
export interface AdoptMarker extends LabSeedAdoptionRequest {
  readonly ownerReadback: string | null
}

/** The adoption requests of `path` (throws a usage error on any malformed file). */
export function readAdoptMarkers(path: string): readonly AdoptMarker[] {
  const parsed = AdoptFile.safeParse(JSON.parse(readFileSync(path, 'utf8')) as unknown)
  if (!parsed.success) throw new Error(`invalid --adopt-markers file: ${parsed.error.message}`)
  return parsed.data.markers.map(m => ({
    persona: m.persona,
    plaintext: m.plaintext,
    ownerReadback: m.ownerReadback ?? null,
  }))
}

/** Planted and adopted row handles per persona (adopted rows append after the persona's planted ones). */
export function mergeRowMaps(
  planted: ReadonlyMap<string, readonly PersonaPlantedRow[]>,
  adopted: ReadonlyMap<string, readonly PersonaPlantedRow[]>,
): ReadonlyMap<string, readonly PersonaPlantedRow[]> {
  const out = new Map<string, readonly PersonaPlantedRow[]>(planted)
  for (const [handle, rows] of adopted) out.set(handle, [...(out.get(handle) ?? []), ...rows])
  return out
}

/** `refusalsByTableReason` bucket of a refusal never located in one table (`persona_unknown`, `row_absent`, ...). */
const UNLOCATED = '(unlocated)'

const sortedRecord = (m: ReadonlyMap<string, number>): Record<string, number> =>
  Object.fromEntries([...m].sort(([a], [b]) => a.localeCompare(b)))

/** The secret-free adoption report line (`null`: no adoption requested). */
export function adoptionReport(outcome: LabSeedAdoptionOutcome): Record<string, unknown> {
  if (outcome.kind === 'skipped')
    return { outcome: 'skipped', reason: outcome.reason, detail: outcome.detail }
  const refusals = new Map<string, number>()
  const byTable = new Map<string, Map<string, number>>()
  for (const r of outcome.rows) {
    if (r.status !== 'refused') continue
    refusals.set(r.reason, (refusals.get(r.reason) ?? 0) + 1)
    const tables = byTable.get(r.reason) ?? new Map<string, number>()
    const table = r.table ?? UNLOCATED
    byTable.set(r.reason, tables.set(table, (tables.get(table) ?? 0) + 1))
  }
  return {
    outcome: 'adopted',
    rowsAdopted: outcome.rows.filter(r => r.status === 'adopted').length,
    rowsRefused: outcome.rows.filter(r => r.status === 'refused').length,
    refusalsByReason: sortedRecord(refusals),
    refusalsByTableReason: Object.fromEntries(
      [...byTable].sort(([a], [b]) => a.localeCompare(b)).map(([k, v]) => [k, sortedRecord(v)]),
    ),
    rows: outcome.rows,
    unreachable: outcome.unreachable.map(u => redact(u)),
  }
}

/** `kovo-db-plant` exit code of a partial adoption: some markers adopted, others refused / unchecked. */
export const ADOPTION_PARTIAL_EXIT_CODE = 3

/**
 * An operator-requested adoption settles `complete` only when every marker was attested over every candidate database;
 * `partial` when at least one marker was adopted (and written to the bundle) while another was refused or a candidate
 * database stayed unchecked; `failed` when nothing was adopted at all (a skip, or every marker refused).
 */
export type AdoptionSettlement =
  | { readonly kind: 'complete' }
  | { readonly kind: 'partial'; readonly adopted: number; readonly notAdopted: number }
  | { readonly kind: 'failed' }

export function adoptionSettlementOf(outcome: LabSeedAdoptionOutcome): AdoptionSettlement {
  if (outcome.kind === 'skipped') return { kind: 'failed' }
  const adopted = outcome.rows.filter(r => r.status === 'adopted').length
  const notAdopted = outcome.rows.length - adopted
  if (notAdopted === 0 && outcome.unreachable.length === 0) return { kind: 'complete' }
  return adopted === 0 ? { kind: 'failed' } : { kind: 'partial', adopted, notAdopted }
}
