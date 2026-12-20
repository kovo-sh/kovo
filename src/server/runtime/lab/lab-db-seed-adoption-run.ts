/**
 * Lab DB seed adoption entry (`layer: runtime`, `lab-db-seed-adoption.ts` sibling): enumerates the lab's candidate
 * databases, isolates every one that fails introspection (`partitionReachableDatabases`: an unreachable sidecar is a
 * warning, never read and never adopted from), runs the per-database adoption rules (`adoptInDatabase`, module doc of
 * `lab-db-seed-adoption.ts`) over each reachable one and settles each request across them: exactly one database may
 * locate a marker at all, an isolated sidecar leaves an absence unproven (`database_unverified`), and a discovery gap
 * (a container or server whose databases could not even be enumerated) proves neither an adoption nor an absence.
 */
import { HOST_MARKER_RE } from '../../../domain/seed-recipe.ts'
import type { PersonaPlantedRow } from '../../../domain/persona.ts'
import { assertNever } from '../../../shared/run-status.ts'
import {
  createDbPlant,
  listOtherPostgresDatabases,
  type DbConnection,
  type DbPlant,
  type DbPlantExecutor,
  type DbSchemaGraph,
} from './db-plant.ts'
import { labDbConnections } from './lab-db-plant-startup.ts'
import {
  adoptInDatabase,
  partitionReachableDatabases,
  type DatabaseReachabilityWarning,
  type DbVerdict,
  type LabSeedAdoptionInput,
  type LabSeedAdoptionOutcome,
  type LabSeedAdoptionRow,
  type Refusal,
} from './lab-db-seed-adoption.ts'

/**
 * How completely the lab's databases were checked: every one, every discovered one but isolated sidecars (absence
 * unproven), or some never even enumerated (`discovery_gap`: neither uniqueness nor absence is provable).
 */
type LabCoverage =
  | { readonly kind: 'complete' }
  | { readonly kind: 'sidecars_isolated' }
  | { readonly kind: 'discovery_gap' }

/**
 * The request's settled row across every reachable database: exactly one database may locate the marker at all. An
 * isolated sidecar never contributes a row; it only leaves an absence unproven (`database_unverified`). Under a
 * discovery gap only a refusal a checked database already decided stands, everything else refuses `database_unverified`.
 */
function settle(
  persona: string,
  verdicts: readonly DbVerdict[],
  coverage: LabCoverage,
): LabSeedAdoptionRow {
  const located = verdicts.filter(
    (v): v is Exclude<DbVerdict, { kind: 'absent' }> => v.kind !== 'absent',
  )
  const refuse = (refusal: Refusal, table: string | null): LabSeedAdoptionRow => ({
    persona,
    status: 'refused',
    ...refusal,
    table,
  })
  const [only] = located
  if (only === undefined)
    return refuse(
      { reason: coverage.kind === 'complete' ? 'row_absent' : 'database_unverified' },
      null,
    )
  const tables = new Set(located.map(v => (v.kind === 'row' ? v.row.table : v.table)))
  if (located.length > 1)
    return refuse({ reason: 'row_ambiguous' }, tables.size === 1 ? [...tables][0]! : null)
  switch (only.kind) {
    case 'refused': {
      const { kind: _kind, table, ...refusal } = only
      return refuse(refusal, table)
    }
    case 'row': {
      if (coverage.kind === 'discovery_gap')
        return refuse({ reason: 'database_unverified' }, only.row.table)
      const { table, pkCol, markerCol, pk } = only.row
      return { persona, status: 'adopted', table, pkCol, markerCol, pk, markerMatch: only.match }
    }
    default:
      return assertNever(only, 'DbVerdict')
  }
}

interface CandidateDatabase {
  readonly id: string
  readonly plant: DbPlant
  readonly graph: DbSchemaGraph | null
}

/**
 * Every connection of the lab plus (Postgres) the server's other databases, each verified by introspection; one that
 * fails introspection is isolated (`partitionReachableDatabases`, `skipped`). An enumeration gap is a discovery gap
 * appended to `discoveryGaps`.
 */
async function adoptionDatabases(
  exec: DbPlantExecutor,
  conns: readonly DbConnection[],
  discoveryGaps: string[],
  signal: AbortSignal,
): Promise<{
  readonly databases: readonly { readonly plant: DbPlant; readonly graph: DbSchemaGraph }[]
  readonly skipped: readonly DatabaseReachabilityWarning[]
}> {
  const all: DbConnection[] = [...conns]
  for (const conn of conns) {
    if (conn.engine !== 'postgres') continue
    try {
      const others = await listOtherPostgresDatabases({ ...conn, engine: 'postgres' }, exec, signal)
      for (const database of others)
        // psql reads a `--dbname` holding `=` or a URI scheme as a connection string: never checked, so recorded.
        if (database.includes('=') || database.includes('://'))
          discoveryGaps.push(`postgres@${conn.container}: database name ${database} is not plain`)
        else all.push({ ...conn, database })
    } catch (err) {
      signal.throwIfAborted()
      discoveryGaps.push(`postgres@${conn.container} databases: ${(err as Error).message}`)
    }
  }
  const candidates: CandidateDatabase[] = []
  const failed = new Map<string, string>()
  for (const conn of all) {
    const plant = createDbPlant(conn, exec)
    const where = conn.engine === 'sqlite' ? conn.file : conn.database
    const id = `${conn.engine}@${conn.container}:${where}`
    try {
      candidates.push({ id, plant, graph: await plant.introspect(signal) })
    } catch (err) {
      signal.throwIfAborted()
      candidates.push({ id, plant, graph: null })
      failed.set(id, (err as Error).message)
    }
  }
  const { reachable, skipped } = partitionReachableDatabases(candidates, failed)
  const databases = reachable.flatMap(({ plant, graph }) =>
    graph !== null && graph.tables.size > 0 ? [{ plant, graph }] : [],
  )
  return { databases, skipped }
}

/** Attest every operator adoption request against the live lab DB(s) (module doc); never writes a row. */
export async function runLabSeedAdoption(
  input: LabSeedAdoptionInput,
): Promise<LabSeedAdoptionOutcome> {
  const { exec, personas, requests, signal } = input
  const found = await labDbConnections(exec, input.scope, signal)
  switch (found.kind) {
    case 'skipped':
      return found
    case 'connections':
      break
    default:
      return assertNever(found, 'LabDbConnections')
  }
  const isHostMarker = (s: string): boolean =>
    // @syntactic-regex: host-minted canary marker grammar (shared HOST_MARKER_RE)
    HOST_MARKER_RE.test(s)
  const byHandle = new Map(personas.map(p => [p.handle, p] as const))
  const admitted = requests.flatMap(r => {
    const owner = byHandle.get(r.persona)
    return owner !== undefined && isHostMarker(r.plaintext)
      ? [{ owner, plaintext: r.plaintext }]
      : []
  })
  const { databases, skipped } = await adoptionDatabases(
    exec,
    found.conns,
    found.unreachable,
    signal,
  )
  const coverage: LabCoverage =
    found.unreachable.length > 0
      ? { kind: 'discovery_gap' }
      : skipped.length > 0
        ? { kind: 'sidecars_isolated' }
        : { kind: 'complete' }
  for (const w of skipped) found.unreachable.push(`${w.databaseId}: ${w.reason}`)
  const perDb: DbVerdict[][] = []
  for (const db of databases)
    perDb.push(
      await adoptInDatabase(db.plant, db.graph, personas, admitted, input.ownerReadback, signal),
    )
  const adoptedRowsByPersona = new Map<string, PersonaPlantedRow[]>()
  const rows = requests.map((r): LabSeedAdoptionRow => {
    if (!byHandle.has(r.persona))
      return { persona: r.persona, status: 'refused', reason: 'persona_unknown', table: null }
    if (!isHostMarker(r.plaintext)) {
      const reason = 'marker_not_host_grammar'
      return { persona: r.persona, status: 'refused', reason, table: null }
    }
    const at = admitted.findIndex(a => a.owner.handle === r.persona && a.plaintext === r.plaintext)
    const verdicts = perDb.map(v => v[at]!)
    const settled = settle(r.persona, verdicts, coverage)
    const row = verdicts.find(v => v.kind === 'row')
    const prior: PersonaPlantedRow[] = adoptedRowsByPersona.get(r.persona) ?? []
    // Custody closure: one marker, one handle per owner (a repeated request never doubles it into an orphan pair).
    if (
      settled.status === 'adopted' &&
      row?.kind === 'row' &&
      !prior.some(p => p.plaintext === r.plaintext)
    )
      adoptedRowsByPersona.set(r.persona, [...prior, row.row])
    return settled
  })
  return { kind: 'adopted', rows, adoptedRowsByPersona, unreachable: found.unreachable }
}
