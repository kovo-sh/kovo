/**
 * DJ-DBDIFF S2: the run's lab DB row snapshot port (`layer: runtime`). `bindLabDbSnapshotPort` resolves the run's lab
 * databases once (`connections`: `discoverKovoLabDbConnections` in production, expanded to every PostgreSQL server's
 * sibling databases by `expandPostgresSiblingDatabases`), introspects each candidate through a
 * `DbPlant`, and reads every capture through `captureDbRowSnapshot` on the ONE plant whose catalog holds every target
 * table (several or none: a `refused` capture naming why, never a guess), and every canary location through
 * `locateDbCanaries` across ALL reachable databases. DJ-DB-OWNERSHIP-PLANE S2 (CE-5): a candidate database that fails
 * introspection is unverified, never skipped: it may hold a target table, the canary or a foreign copy of it, so while
 * one stands every capture is refused `database_unverified` and every location refuses `database_unverified`. A failed
 * discovery is not cached: the next read retries it. The port never throws: every failure is a typed refusal.
 */
import { createDbPlant, type DbConnection, type DbPlant, type DbPlantExecutor } from './db-plant.ts'
import {
  captureDbRowSnapshot,
  locateDbCanaries,
  type CanaryLocation,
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
  /** Candidates whose catalog introspection failed (`<engine>: <error>`): any one refuses every read (CE-5). */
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
  const unverified = 'database_unverified'
  return {
    kind: 'bound',
    capture: async (targets, ownership, signal): Promise<DbSnapshotReadOutcome> => {
      const tables = [...new Set(targets.map(t => t.table))].sort()
      const refused = (reason: string): DbSnapshotReadOutcome => ({
        catalogDigest: '',
        tables,
        ownershipDigest: '',
        capture: { kind: 'refused', reason },
        ownerParents: new Map(),
        unresolvedParties: [],
      })
      let resolved: Resolved
      try {
        resolved = await resolve(signal)
      } catch (err) {
        if (signal.aborted)
          return {
            ...refused(''),
            capture: { kind: 'truncated', cause: 'read_aborted' },
          }
        return refused(`lab_db_discovery_failed: ${errText(err)}`)
      }
      if (resolved.skipped.length > 0) return refused([unverified, ...resolved.skipped].join('; '))
      const holding = resolved.plants.filter(p => tables.every(t => p.tables.has(t)))
      if (holding.length === 0) return refused('lab_db_tables_unmatched')
      if (holding.length > 1) return refused('lab_db_ambiguous')
      return captureDbRowSnapshot(holding[0]!.plant, targets, ownership, signal)
    },
    locate: async (canaries, ownership, signal): Promise<readonly CanaryLocation[]> => {
      const all = (reason: Extract<CanaryLocation, { kind: 'refused' }>['reason']) =>
        canaries.map((): CanaryLocation => ({ kind: 'refused', reason }))
      try {
        const resolved = await resolve(signal)
        if (resolved.skipped.length > 0) return all(unverified)
        const plants = resolved.plants.map(p => p.plant)
        return await locateDbCanaries(plants, canaries, ownership, signal)
      } catch {
        // A discovery or read failure leaves every database unverified: no location is provable (fail closed).
        return all(unverified)
      }
    },
  }
}
