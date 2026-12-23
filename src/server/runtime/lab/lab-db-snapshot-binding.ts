/**
 * DJ-DBDIFF S2: the run's lab DB row snapshot port (`layer: runtime`). `bindLabDbSnapshotPort` resolves the run's lab
 * databases once (`connections`: `discoverKovoLabDbConnections` in production, expanded to every DB server's
 * sibling databases by `expandServerSiblingDatabases`), introspects each candidate through a
 * `DbPlant`, and reads every capture through `captureDbRowSnapshot` on the ONE plant whose catalog holds every target
 * table (several or none: a `refused` capture naming why, never a guess), and every canary location through
 * `locateDbCanaries` across ALL reachable databases. Verification is tracked per database (PULSE13 S3, narrowing
 * DJ-DB-OWNERSHIP-PLANE CE-5): a candidate that fails introspection is unverified, so a capture whose target tables no
 * verified database holds (they may sit in an unverified one) refuses `database_unverified`, as does every read when
 * zero candidates verified; one unintrospectable auxiliary database never blanks out a verified database that holds
 * the read, nor relabels a verified database's `row_absent` locate answer (a refused location arms nothing either
 * way). A failed discovery is not cached: the next read retries it. The port never throws: every failure is a typed
 * refusal, and a `database_unverified` location names its cause (`detail`).
 *
 * `prewarmSignal` (the run's lifetime) starts that discovery eagerly, so it overlaps the prove script instead of
 * running inside the settlement clock; each read races the shared resolution against its OWN signal, so a per-round
 * abort refuses at once (`read_aborted` / `locate_aborted`) without cancelling the run-level discovery. Each verified
 * database's introspected catalog is kept and reused by `locateDbCanaries` (no re-introspection per locate).
 */
import {
  createDbPlant,
  type DbConnection,
  type DbPlant,
  type DbPlantExecutor,
  type DbSchemaGraph,
} from './db-plant.ts'
import { captureCreatePostSnapshot, captureCreatePreSnapshot } from './db-row-create-scan.ts'
import {
  captureDbRowSnapshot,
  captureDbScopeSnapshot,
  locateDbCanaries,
  type CanaryLocation,
  type DbCreatePreRead,
  type DbCreatePostRead,
  type DbSnapshotPort,
  type DbSnapshotReadOutcome,
} from './db-row-snapshot.ts'
import { expandServerSiblingDatabases } from './lab-db-server-siblings.ts'

/** The run's lab DB discovery plus the sandbox-ruled engine executor its reads ride. */
export interface LabDbSnapshotBindingArgs {
  readonly exec: DbPlantExecutor
  readonly connections: (signal: AbortSignal) => Promise<readonly DbConnection[]>
  /** The run's lifetime: when set (and live), discovery starts at bind time instead of on the first read. */
  readonly prewarmSignal?: AbortSignal
}

interface Resolved {
  readonly plants: readonly {
    readonly plant: DbPlant
    readonly graph: DbSchemaGraph
    readonly tables: ReadonlySet<string>
  }[]
  /**
   * Candidates whose catalog introspection failed (`<engine>: <error>`): a read no verified database answers (or every
   * read, when no candidate verified) refuses `database_unverified` naming them.
   */
  readonly skipped: readonly string[]
}

const errText = (err: unknown): string => (err instanceof Error ? err.message : String(err))

/** `work`, or a rejection with `signal`'s reason the moment `signal` aborts (`work` itself keeps running). */
function raceAbort<T>(work: Promise<T>, signal: AbortSignal): Promise<T> {
  if (signal.aborted) return Promise.reject(signal.reason as unknown)
  return new Promise<T>((resolve, reject) => {
    const onAbort = (): void => reject(signal.reason as unknown)
    signal.addEventListener('abort', onAbort, { once: true })
    work.then(
      value => {
        signal.removeEventListener('abort', onAbort)
        resolve(value)
      },
      (err: unknown) => {
        signal.removeEventListener('abort', onAbort)
        reject(err)
      },
    )
  })
}

/** A row-free read of `tables` that names why it was refused (the one refusal shape every capture fails closed to). */
const refusedRead = (tables: readonly string[], reason: string): DbSnapshotReadOutcome => ({
  catalogDigest: '',
  tables,
  ownershipDigest: '',
  capture: { kind: 'refused', reason },
  ownerProofs: new Map(),
  unresolvedParties: [],
})

/** The ONE verified lab database a whole-DB read rides, or why there is none (a skipped candidate may be the app's). */
function onlyPlant(resolved: Resolved): Resolved['plants'][number] | string {
  if (resolved.skipped.length > 0) return ['database_unverified', ...resolved.skipped].join('; ')
  const [only, ...more] = resolved.plants
  if (only === undefined) return 'lab_db_tables_unmatched'
  return more.length > 0 ? 'lab_db_ambiguous' : only
}

/** The bound snapshot port over the run's lab databases (module doc). */
export function bindLabDbSnapshotPort(args: LabDbSnapshotBindingArgs): DbSnapshotPort {
  let resolving: Promise<Resolved> | null = null
  const resolve = (signal: AbortSignal): Promise<Resolved> => {
    resolving ??= (async () => {
      // Every DB server's sibling databases too (an app schema outside the image's default database); a server whose
      // databases cannot all be read is a failed discovery, so a table there can never hide an ambiguous match.
      const expanded = await expandServerSiblingDatabases(
        await args.connections(signal),
        args.exec,
        signal,
      )
      if (expanded.gaps.length > 0) throw new Error(expanded.gaps.join('; '))
      // Every candidate introspected in parallel; the verified / skipped order stays the discovery order.
      const outcomes = await Promise.all(
        expanded.conns.map(async conn => {
          const plant = createDbPlant(conn, args.exec)
          try {
            const graph = await plant.introspect(signal)
            return { kind: 'verified', plant, graph, tables: new Set(graph.tables.keys()) } as const
          } catch (err) {
            // A candidate that is no database (or not this engine) holds no target table: never a capture source.
            signal.throwIfAborted()
            return { kind: 'skipped', why: `${conn.engine}: ${errText(err)}` } as const
          }
        }),
      )
      return {
        plants: outcomes.flatMap(o => (o.kind === 'verified' ? [o] : [])),
        skipped: outcomes.flatMap(o => (o.kind === 'skipped' ? [o.why] : [])),
      }
    })().catch((err: unknown) => {
      resolving = null
      throw err
    })
    return resolving
  }
  const prewarm = args.prewarmSignal
  // A failed prewarm is not cached (`resolving` resets): the first read retries discovery and names its failure.
  if (prewarm !== undefined && !prewarm.aborted) resolve(prewarm).then(undefined, () => undefined)
  const unverified = 'database_unverified'
  /** The ONE verified lab database of a whole-DB read (`onlyPlant`), resolved under the read's own signal. */
  const onePlantOf = async (
    signal: AbortSignal,
  ): Promise<
    | { readonly kind: 'plant'; readonly plant: Resolved['plants'][number] }
    | { readonly kind: 'refused'; readonly reason: string }
    | { readonly kind: 'aborted' }
  > => {
    let resolved: Resolved
    try {
      resolved = await raceAbort(resolve(signal), signal)
    } catch (err) {
      if (signal.aborted) return { kind: 'aborted' }
      return { kind: 'refused', reason: `lab_db_discovery_failed: ${errText(err)}` }
    }
    const only = onlyPlant(resolved)
    return typeof only === 'string'
      ? { kind: 'refused', reason: only }
      : { kind: 'plant', plant: only }
  }
  return {
    kind: 'bound',
    capture: async (targets, ownership, signal): Promise<DbSnapshotReadOutcome> => {
      const tables = [...new Set(targets.map(t => t.table))].sort()
      const refused = (reason: string): DbSnapshotReadOutcome => refusedRead(tables, reason)
      let resolved: Resolved
      try {
        resolved = await raceAbort(resolve(signal), signal)
      } catch (err) {
        if (signal.aborted)
          return {
            ...refused(''),
            capture: { kind: 'truncated', cause: 'read_aborted' },
          }
        return refused(`lab_db_discovery_failed: ${errText(err)}`)
      }
      const unverifiedReason = [unverified, ...resolved.skipped].join('; ')
      if (resolved.plants.length === 0 && resolved.skipped.length > 0)
        return refused(unverifiedReason)
      const holding = resolved.plants.filter(p => tables.every(t => p.tables.has(t)))
      // The tables may sit in an unverified candidate: never `unmatched` while one stands.
      if (holding.length === 0)
        return refused(resolved.skipped.length > 0 ? unverifiedReason : 'lab_db_tables_unmatched')
      if (holding.length > 1) return refused('lab_db_ambiguous')
      return captureDbRowSnapshot(holding[0]!.plant, targets, ownership, signal, holding[0]!.graph)
    },
    // KU-3: every row of the ONE verified lab database (an unverified candidate may be the one the app writes).
    captureScope: async (signal): Promise<DbSnapshotReadOutcome> => {
      const one = await onePlantOf(signal)
      if (one.kind === 'aborted')
        return { ...refusedRead([], ''), capture: { kind: 'truncated', cause: 'read_aborted' } }
      if (one.kind === 'refused') return refusedRead([], one.reason)
      return captureDbScopeSnapshot(one.plant.plant, one.plant.graph, signal)
    },
    // DB-BINDING S2: the owner-create span reads the ONE verified lab database whole (keys only), like `captureScope`.
    captureCreatePre: async (canary, ownership, signal): Promise<DbCreatePreRead> => {
      const one = await onePlantOf(signal)
      if (one.kind === 'aborted') return { kind: 'truncated', cause: 'read_aborted' }
      if (one.kind === 'refused') return { kind: 'refused', reason: one.reason }
      const { plant, graph } = one.plant
      return captureCreatePreSnapshot(plant, canary, ownership, signal, graph)
    },
    captureCreatePost: async (canary, ownership, signal): Promise<DbCreatePostRead> => {
      const one = await onePlantOf(signal)
      if (one.kind === 'aborted') return { kind: 'truncated', cause: 'read_aborted' }
      if (one.kind === 'refused') return { kind: 'refused', reason: one.reason }
      const { plant, graph } = one.plant
      return captureCreatePostSnapshot(plant, canary, ownership, signal, graph)
    },
    locate: async (canaries, ownership, signal): Promise<readonly CanaryLocation[]> => {
      // Every refusal here fails closed with its cause named (`detail`), never an erased exception.
      const all = (detail: string) =>
        canaries.map((): CanaryLocation => ({ kind: 'refused', reason: unverified, detail }))
      let resolved: Resolved
      try {
        resolved = await raceAbort(resolve(signal), signal)
      } catch (err) {
        if (signal.aborted) return all(`locate_aborted: lab_db_discovery: ${errText(err)}`)
        return all(`lab_db_discovery_failed: ${errText(err)}`)
      }
      if (resolved.plants.length === 0)
        return all(
          resolved.skipped.length > 0 ? resolved.skipped.join('; ') : 'lab_db_none_reachable',
        )
      try {
        // A canary no verified database holds stays `row_absent` of those databases: an unverified auxiliary candidate
        // never relabels a verified database's answer (the skipped candidates are named on `capture` refusals).
        return await locateDbCanaries(
          resolved.plants.map(p => p.plant),
          canaries,
          ownership,
          signal,
          'one',
          resolved.plants.map(p => p.graph),
        )
      } catch (err) {
        // A read failure leaves no location provable (fail closed), naming the failure; an aborted read (the
        // settlement clock) is named as such, still arming nothing.
        if (signal.aborted) return all(`locate_aborted: ${errText(err)}`)
        return all(`lab_db_locate_failed: ${errText(err)}`)
      }
    },
  }
}
