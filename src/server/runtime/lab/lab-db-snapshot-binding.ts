/**
 * DJ-DBDIFF S2: the run's lab DB row snapshot port (`layer: runtime`). `bindLabDbSnapshotPort` resolves the run's lab
 * databases once (`connections`: `discoverKovoLabDbConnections` in production, expanded to every PostgreSQL server's
 * sibling databases by `expandPostgresSiblingDatabases`), introspects each candidate through a
 * `DbPlant`, and reads every capture through `captureDbRowSnapshot` on the ONE plant whose catalog holds every target
 * table (several or none: a `refused` capture naming why, never a guess). A failed discovery is not cached: the next
 * capture retries it. The port never throws: every failure is a typed `refused` / `truncated` capture.
 */
import { createDbPlant, type DbConnection, type DbPlant, type DbPlantExecutor } from './db-plant.ts'
import {
  captureDbRowSnapshot,
  type DbSnapshotPort,
  type DbSnapshotReadOutcome,
} from './db-row-snapshot.ts'
import { expandPostgresSiblingDatabases } from './lab-db-postgres-siblings.ts'

/** The run's lab DB discovery plus the sandbox-ruled engine executor its reads ride. */
export interface LabDbSnapshotBindingArgs {
  readonly exec: DbPlantExecutor
  readonly connections: (signal: AbortSignal) => Promise<readonly DbConnection[]>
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
      // Every PostgreSQL server's sibling databases too (an app schema outside `POSTGRES_DB`); a server whose
      // databases cannot all be read is a failed discovery, so a table there can never hide an ambiguous match.
      const expanded = await expandPostgresSiblingDatabases(
        await args.connections(signal),
        args.exec,
        signal,
      )
      if (expanded.gaps.length > 0) throw new Error(expanded.gaps.join('; '))
      for (const conn of expanded.conns) {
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
