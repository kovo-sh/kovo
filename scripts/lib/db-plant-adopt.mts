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
 *
 * `--adopt-bundle-markers` (`bundleAdoptMarkers`) also requests every bundle `canaryMarkers` entry in the host marker
 * grammar that no `plantedRows` handle covers yet, through the SAME `runLabSeedAdoption` rules: only DB-proven rows are
 * written; a refused bundle marker stays an `unattested_read_seed` (never swept, never an owner anchor).
 *
 * Adoption itself only reads. `raiseLabBootSequenceFloors` is the separate lab-boot write step the CLI runs after it.
 */
import { readFileSync } from 'node:fs'
import { z } from 'zod'
import type { PersonaPlantedRow } from '../../src/domain/persona.ts'
import { HOST_MARKER_RE } from '../../src/domain/seed-recipe.ts'
import type { PersonaBundleEntry } from '../../src/server/runtime/lab/persona-bundle.ts'
import type {
  LabSeedAdoptionOutcome,
  LabSeedAdoptionRow,
  LabSeedAdoptionRequest,
} from '../../src/server/runtime/lab/lab-db-seed-adoption.ts'
import {
  randomSequenceFloorBase,
  type SequenceFloorReport,
  type SequenceFloorSkipReason,
} from '../../src/server/runtime/lab/db-plant-sequence-floor.ts'
import {
  createDbPlant,
  type DbEngine,
  type DbPlantExecutor,
} from '../../src/server/runtime/lab/db-plant.ts'
import {
  expandServerSiblingDatabases,
  redactSecrets,
} from '../../src/server/runtime/lab/lab-db-anchor.ts'
import {
  type LabDbPlantSkipReason,
  type LabDbScope,
  labDbConnections,
} from '../../src/server/runtime/lab/lab-db-plant-startup.ts'
import { redact } from '../../src/server/redact.ts'
import { assertNever } from '../../src/shared/run-status.ts'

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

/** Which adoption requests one `--auto` run sends: the operator file's, then the bundle-derived ones (`--adopt-bundle-markers`). */
export interface AdoptRequestSource {
  /** `--adopt-markers` requests (empty: no file). */
  readonly explicit: readonly AdoptMarker[]
  /** `--adopt-bundle-markers`: derive requests from the bundle's own unadopted `canaryMarkers`. */
  readonly bundle: 'derive' | 'off'
}

/** The adoption requests of one run, explicit first (their settlement keeps the `--adopt-markers` exit contract). */
export interface AdoptRequests {
  readonly requests: readonly AdoptMarker[]
  /** The leading `requests` that came from `--adopt-markers` (`0`: bundle-derived only). */
  readonly explicitCount: number
}

const isHostMarker = (s: string): boolean =>
  // @syntactic-regex: host-minted canary marker grammar (shared HOST_MARKER_RE)
  HOST_MARKER_RE.test(s)

/**
 * Every persona's `canaryMarkers` entry in the host marker grammar that none of its `plantedRows` covers yet, as an
 * owner-readback-less adoption request; a marker an explicit `--adopt-markers` request already names is left to it
 * (explicit requests and their `ownerReadback` take precedence), and each (persona, marker) is requested once.
 */
export function bundleAdoptMarkers(
  entries: readonly Pick<PersonaBundleEntry, 'handle' | 'canaryMarkers' | 'plantedRows'>[],
  explicit: readonly AdoptMarker[],
): readonly AdoptMarker[] {
  const named = new Set(explicit.map(m => m.plaintext))
  return entries.flatMap(e => {
    const covered = new Set(e.plantedRows.map(r => r.plaintext))
    return [...new Set(e.canaryMarkers)]
      .filter(m => isHostMarker(m) && !covered.has(m) && !named.has(m))
      .map(plaintext => ({ persona: e.handle, plaintext, ownerReadback: null }))
  })
}

/** `--adopt-markers <file>` (`undefined`: none) and `--adopt-bundle-markers` as one request source. */
export function adoptRequestSourceOf(
  file: string | undefined,
  bundle: boolean,
): AdoptRequestSource {
  return {
    explicit: file === undefined ? [] : readAdoptMarkers(file),
    bundle: bundle ? 'derive' : 'off',
  }
}

/** The run's adoption requests (`requests` empty: no adoption requested). */
export function adoptRequestsOf(
  source: AdoptRequestSource,
  entries: readonly PersonaBundleEntry[],
): AdoptRequests {
  const derived = source.bundle === 'derive' ? bundleAdoptMarkers(entries, source.explicit) : []
  return { requests: [...source.explicit, ...derived], explicitCount: source.explicit.length }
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

/**
 * Adopted / requested counts on one scope each: the leading `explicitCount` rows are the `--adopt-markers` requests
 * (the `adoptionExitOf` scope), the rest bundle-derived; `adopted <= requested` holds per scope.
 */
interface AdoptionScopeCounts {
  readonly explicit: { readonly adopted: number; readonly requested: number }
  readonly bundle: { readonly adopted: number; readonly requested: number }
}

function adoptionScopeCountsOf(
  rows: readonly LabSeedAdoptionRow[],
  explicitCount: number,
): AdoptionScopeCounts {
  const adoptedIn = (scope: readonly LabSeedAdoptionRow[]): number =>
    scope.filter(r => r.status === 'adopted').length
  const explicit = rows.slice(0, explicitCount)
  const bundle = rows.slice(explicitCount)
  return {
    explicit: { adopted: adoptedIn(explicit), requested: explicit.length },
    bundle: { adopted: adoptedIn(bundle), requested: bundle.length },
  }
}

/** The secret-free adoption report line (`null`: no adoption requested). */
export function adoptionReport(
  outcome: LabSeedAdoptionOutcome,
  explicitCount: number,
): Record<string, unknown> {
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
    ...adoptionScopeCountsOf(outcome.rows, explicitCount),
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

/** How an adoption ends the run: no adoption verdict changes the exit, or a non-zero exit plus its stderr line. */
export type AdoptionExit =
  | { readonly kind: 'continue' }
  | { readonly kind: 'exit'; readonly code: number; readonly diagnostic: string }

/**
 * The exit of one run's adoption. With `--adopt-markers` requests, their own rows settle the unchanged contract
 * (`complete` continues, `partial` exits 3, `failed` exits 1; bundle-derived rows never change it). Bundle-derived only:
 * every DB-proven row is already written and the report counts each refusal, so only an engine failure (the container
 * / DB engine CLI itself, `engine_unavailable`) exits 1; a refused bundle marker stays an `unattested_read_seed`.
 */
export function adoptionExitOf(
  outcome: LabSeedAdoptionOutcome,
  explicitCount: number,
): AdoptionExit {
  if (explicitCount === 0)
    return outcome.kind === 'skipped' && outcome.reason === 'engine_unavailable'
      ? {
          kind: 'exit',
          code: 1,
          diagnostic: 'kovo-db-plant: --adopt-bundle-markers: engine_unavailable\n',
        }
      : { kind: 'continue' }
  const settled = adoptionSettlementOf(
    outcome.kind === 'adopted'
      ? { ...outcome, rows: outcome.rows.slice(0, explicitCount) }
      : outcome,
  )
  if (settled.kind === 'complete') return { kind: 'continue' }
  const partial =
    settled.kind === 'partial'
      ? ` (partial: ${settled.adopted} adopted, ${settled.notAdopted} not)`
      : ''
  return {
    kind: 'exit',
    code: settled.kind === 'partial' ? ADOPTION_PARTIAL_EXIT_CODE : 1,
    diagnostic: `kovo-db-plant: --adopt-markers: not every marker was attested by the lab DB${partial}\n`,
  }
}

// ------------------------------------------------------------------------------------------------ sequence floors

/** One lab database's raise. */
interface DatabaseSequenceFloor {
  readonly engine: DbEngine
  readonly container: string
  readonly database: string
  readonly floor: SequenceFloorReport
}

/** The lab-boot raise over every database of the lab, or the typed skip of a lab with no reachable discovery. */
export type LabBootSequenceFloors =
  | {
      readonly kind: 'raised'
      readonly databases: readonly DatabaseSequenceFloor[]
      /** Databases (or servers) whose counters were never reached, with the engine's reason. */
      readonly unreachable: readonly string[]
    }
  | { readonly kind: 'skipped'; readonly reason: LabDbPlantSkipReason; readonly detail: string }

/**
 * The lab-boot write step of a pre-seeded lab: raises every integer key counter of each lab database to one run's floor
 * (`raiseSequenceFloors`, upward only, no row written), so a record the app creates next never reuses a seeded row's
 * small key. The databases are the ones seed adoption reads; one that fails is named in `unreachable` and the rest are
 * still raised. An operator abort propagates.
 */
export async function raiseLabBootSequenceFloors(
  exec: DbPlantExecutor,
  scope: LabDbScope,
  signal: AbortSignal,
): Promise<LabBootSequenceFloors> {
  const found = await labDbConnections(exec, scope, signal)
  if (found.kind === 'skipped') return found
  const { conns, gaps } = await expandServerSiblingDatabases(found.conns, exec, signal)
  const secretFree = (text: string): string => redact(redactSecrets(text, conns))
  const unreachable = [...found.unreachable, ...gaps.map(g => g.detail)].map(secretFree)
  const floorBase = randomSequenceFloorBase()
  const databases: DatabaseSequenceFloor[] = []
  for (const conn of conns) {
    const { engine, container } = conn
    const database = conn.engine === 'sqlite' ? conn.file : conn.database
    try {
      const plant = createDbPlant(conn, exec)
      if ((await plant.introspect(signal)).tables.size === 0) continue
      const raised = await plant.raiseSequenceFloors(floorBase, signal)
      const skipped = raised.skipped.map(s => ({
        ...s,
        detail: s.detail === null ? null : secretFree(s.detail),
      }))
      databases.push({ engine, container, database, floor: { ...raised, skipped } })
    } catch (err) {
      signal.throwIfAborted()
      const reason = err instanceof Error ? err.message : String(err)
      unreachable.push(secretFree(`${engine}@${container.slice(0, 12)}:${database}: ${reason}`))
    }
  }
  return { kind: 'raised', databases, unreachable }
}

/** True when the skipped counter could have been raised but was not; false when no raise exists for it. */
function isFailedRaise(reason: SequenceFloorSkipReason): boolean {
  switch (reason) {
    case 'above_type_ceiling':
    case 'not_ascending':
    case 'sqlite_rowid_untracked':
      return false
    case 'access_denied':
    case 'bump_rejected':
    case 'key_max_unreadable':
    case 'catalog_unreadable':
      return true
    default:
      return assertNever(reason, 'SequenceFloorSkipReason')
  }
}

/** The report of the lab-boot raise: its counter, the skips per typed reason, and each database's own report. */
export function sequenceFloorsReport(floors: LabBootSequenceFloors): Record<string, unknown> {
  if (floors.kind === 'skipped')
    return { outcome: 'skipped', reason: floors.reason, detail: redact(floors.detail) }
  const skips = new Map<string, number>()
  for (const { reason } of floors.databases.flatMap(d => d.floor.skipped))
    skips.set(reason, (skips.get(reason) ?? 0) + 1)
  return {
    outcome: 'raised',
    counters: {
      'lab_db_boot.sequences_bumped': floors.databases.reduce(
        (n, d) => n + d.floor.sequencesBumped,
        0,
      ),
    },
    skippedByReason: sortedRecord(skips),
    databases: floors.databases.map(d => ({ ...d, container: d.container.slice(0, 12) })),
    unreachable: floors.unreachable,
  }
}

/** One stderr line per counter or database the raise failed on (empty: none failed). */
export function sequenceFloorsDiagnostic(floors: LabBootSequenceFloors): string {
  const failed =
    floors.kind === 'skipped'
      ? [`${floors.reason}: ${redact(floors.detail)}`]
      : [
          ...floors.unreachable,
          ...floors.databases.flatMap(d =>
            d.floor.skipped
              .filter(s => isFailedRaise(s.reason))
              .map(s => `${d.database} ${s.sequence}: ${s.reason} ${s.detail ?? ''}`.trimEnd()),
          ),
        ]
  // An engine CLI error may span lines; each failure stays one line.
  const oneLine = (text: string): string =>
    text
      .split('\n')
      .map(part => part.trim())
      .filter(part => part !== '')
      .join(' ')
  return failed.map(f => `kovo-db-plant: sequence floor not raised: ${oneLine(f)}\n`).join('')
}
