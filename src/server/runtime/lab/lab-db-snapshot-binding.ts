/**
 * DJ-DBDIFF S2: the run's lab DB row snapshot port (`layer: runtime`). `bindLabDbSnapshotPort` resolves the run's lab
 * databases once (`connections`: `discoverKovoLabDbConnections` in production), introspects each candidate through a
 * `DbPlant`, and reads every capture through `captureDbRowSnapshot` on the ONE plant whose catalog holds every target
 * table (several or none: a `refused` capture naming why, never a guess). A failed discovery is not cached: the next
 * capture retries it. The port never throws: every failure is a typed `refused` / `truncated` capture.
 *
 * Child-process scans receive the scope through `KOVO_LAB_DB_SNAPSHOT_MAP` (mirroring `lab-fs-sentinel-handoff.ts`):
 * a JSON object `{ "<target origin>": KovoLabDbScope }` written by the launcher that owns the lab; this module only
 * reads it (`labDbSnapshotScopeFromEnv`), failing closed on a malformed map.
 */
import { z } from 'zod'
import { createDbPlant, type DbConnection, type DbPlant, type DbPlantExecutor } from './db-plant.ts'
import {
  captureDbRowSnapshot,
  type DbSnapshotPort,
  type DbSnapshotReadOutcome,
} from './db-row-snapshot.ts'
import type { KovoLabDbScope } from './lab-db-scope-kovo.ts'

/** The run's lab DB discovery plus the sandbox-ruled engine executor its reads ride. */
export interface LabDbSnapshotBindingArgs {
  readonly exec: DbPlantExecutor
  readonly connections: (signal: AbortSignal) => Promise<readonly DbConnection[]>
}

/** Env var of the child-process scope handoff (module doc). */
const LAB_DB_SNAPSHOT_MAP_ENV = 'KOVO_LAB_DB_SNAPSHOT_MAP'

const scopeSchema = z.union([
  z.object({ kind: z.literal('kovo_lab'), runId: z.string().min(1) }).strict(),
  z
    .object({
      kind: z.literal('compose_project'),
      project: z.string().min(1),
      runtime: z.enum(['docker', 'podman']),
    })
    .strict(),
])
const mapSchema = z.record(z.string(), scopeSchema)

/** The handed-off scope of `origin` (`null`: no map, or no entry for it); a malformed map throws. */
export function labDbSnapshotScopeFromEnv(
  env: NodeJS.ProcessEnv,
  origin: string,
): KovoLabDbScope | null {
  const raw = env[LAB_DB_SNAPSHOT_MAP_ENV]
  if (raw === undefined || raw === '') return null
  let json: unknown
  try {
    json = JSON.parse(raw)
  } catch (err) {
    throw new Error(`${LAB_DB_SNAPSHOT_MAP_ENV} is not valid JSON (${(err as Error).name}).`)
  }
  const parsed = mapSchema.safeParse(json)
  if (!parsed.success) throw new Error(`${LAB_DB_SNAPSHOT_MAP_ENV} is malformed.`)
  const key = URL.canParse(origin) ? new URL(origin).origin : origin
  return parsed.data[key] ?? null
}

interface Resolved {
  readonly plants: readonly { readonly plant: DbPlant; readonly tables: ReadonlySet<string> }[]
  /** Candidates whose catalog introspection failed (`<engine>: <error>`), named on an unmatched capture. */
  readonly skipped: readonly string[]
}

const errText = (err: unknown): string => (err instanceof Error ? err.message : String(err))

/** The bound snapshot port over the run's lab databases (module doc). */
export function bindLabDbSnapshotPort(args: LabDbSnapshotBindingArgs): DbSnapshotPort {
  let resolving: Promise<Resolved> | null = null
  const resolve = (signal: AbortSignal): Promise<Resolved> => {
    resolving ??= (async () => {
      const plants: Resolved['plants'][number][] = []
      const skipped: string[] = []
      for (const conn of await args.connections(signal)) {
        const plant = createDbPlant(conn, args.exec)
        try {
          const graph = await plant.introspect(signal)
          plants.push({ plant, tables: new Set(graph.tables.keys()) })
        } catch (err) {
          // A candidate that is no database (or not this engine) holds no target table: never a capture source.
          signal.throwIfAborted()
          skipped.push(`${conn.engine}: ${errText(err)}`)
        }
      }
      return { plants, skipped }
    })().catch((err: unknown) => {
      resolving = null
      throw err
    })
    return resolving
  }
  return {
    kind: 'bound',
    capture: async (targets, ownership, signal): Promise<DbSnapshotReadOutcome> => {
      const tables = [...new Set(targets.map(t => t.table))].sort()
      const refused = (reason: string): DbSnapshotReadOutcome => ({
        catalogDigest: '',
        tables,
        capture: { kind: 'refused', reason },
      })
      let resolved: Resolved
      try {
        resolved = await resolve(signal)
      } catch (err) {
        if (signal.aborted)
          return {
            catalogDigest: '',
            tables,
            capture: { kind: 'truncated', cause: 'read_aborted' },
          }
        return refused(`lab_db_discovery_failed: ${errText(err)}`)
      }
      const holding = resolved.plants.filter(p => tables.every(t => p.tables.has(t)))
      if (holding.length === 0)
        return refused(['lab_db_tables_unmatched', ...resolved.skipped].join('; '))
      if (holding.length > 1) return refused('lab_db_ambiguous')
      return captureDbRowSnapshot(holding[0]!.plant, targets, ownership, signal)
    },
  }
}
