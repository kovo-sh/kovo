/**
 * DJ-DBDIFF S2: the run's lab DB row snapshot port (`layer: runtime`). `bindLabDbSnapshotPort` resolves the run's lab
 * databases once (`connections`: `discoverKovoLabDbConnections` in production), introspects each candidate through a
 * `DbPlant` (`surveyDbCandidates`: an app container that only dials a DB server is no candidate), expands every
 * verified DB server to its sibling databases (`expandServerSiblingDatabases`), and reads every capture through `captureDbRowSnapshot` on the ONE plant whose catalog holds every target
 * table (several or none: a `refused` capture naming why, never a guess), and every canary location through
 * `locateDbCanaries` across ALL reachable databases. Verification is tracked per database (PULSE13 S3, narrowing
 * DJ-DB-OWNERSHIP-PLANE CE-5): a candidate that fails introspection is unverified, so a capture whose target tables no
 * verified database holds (they may sit in an unverified one) refuses `database_unverified`, as does every read when
 * zero candidates verified. A candidate discovery itself could not reach (`KovoLabDbDiscovery.gaps`) is unverified the
 * same way: keyed reads a verified database holds still answer, every whole-lab read refuses naming it. One unintrospectable auxiliary database never blanks out a verified database that holds
 * the read, nor relabels a verified database's `row_absent` locate answer (a refused location arms nothing either
 * way). A located row names its database (`plantIndex`), and `capturePlant` reads a bracket there.
 * Only a settled discovery is kept: a failed one, or a provisional one (a transient gap: a neighbour that exited mid-inspect, a server still starting), is retried by the next read, which introspects only what
 * is not verified yet. So is one with a SQLite file still to come (`file_awaited`), which refuses nothing.
 * A keyed read or a locate that the databases verified so far answer needs no retry (`lastResolved`), so a neighbour that
 * never answers costs it no discovery, and no engine error of one; only what they do not hold is looked for again.
 * A verified database keeps its catalog and its `plantIndex` for the run. The port never throws: every failure is a typed
 * refusal, and a `database_unverified` location names its cause (`detail`). D3's key-scoped locate and grant scan span
 * every verified database holding a table (`everyPlant`), so a multi-database lab answers them; a skipped candidate
 * refuses both, since the second addressed row, or the grant, may sit there.
 * P40: a VM template's frozen `S_0` digest (`digestScope`) covers every verified database host-side only (never
 * sealed, so neither the row ceiling nor the ONE-database rule applies; `db-row-digest-stream.ts`).
 *
 * `prewarmSignal` (the run's lifetime) starts that discovery eagerly, so it overlaps the prove script instead of
 * running inside the settlement clock; the shared resolution runs under its own signal (`sharedWork`) and each read waits
 * on it under the read's, so a per-round abort refuses at once (`read_aborted` / `locate_aborted`) without cancelling
 * the discovery another read (or the run's prewarm) still waits on. Each verified
 * database's introspected catalog is kept and reused by `locateDbCanaries` (no re-introspection per locate).
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { DbRowObservation } from '../../host-db-snapshot-log.ts'
import type { DbConnection, DbPlant, DbPlantExecutor, DbSchemaGraph } from './db-plant.ts'
import { drainReadSessions } from './db-plant-read-session.ts'
import { unreadableTablesOf } from './db-plant-reads.ts'
import { scopeDigester, unattestedDigest } from './db-row-digest-stream.ts'
import { locateAddressedRowsAll, locateOwnedRowKeys, scanGrantRowsOf } from './db-row-locate.ts'
import { locateDbCanaries } from './db-row-canary-locate.ts'
import {
  captureDbRowSnapshot,
  captureDbScopeWithKeyless,
  LAB_DB_NONE_REACHABLE,
  scopeRowsOf,
  type AddressedRows,
  type CanaryLocation,
  type CreatePlant,
  type DbScopeRead,
  type DbSnapshotPort,
  type DbSnapshotReadOutcome,
  type GrantScan,
  type OwnedRowKeys,
} from './db-row-snapshot.ts'
import {
  connKey,
  expandServerSiblingDatabases,
  isUnreadDb,
  type LabDbGap,
  redactSecrets,
  unlistedGaps,
} from './lab-db-anchor.ts'
import type { KovoLabDbDiscovery } from './lab-db-scope-kovo.ts'
import { labCopyPlants, type ReadLabCopy } from './lab-copy-rows.ts'
import {
  introspectCandidate,
  surveyDbCandidates,
  type VerifiedDbCandidate,
} from './lab-db-server-candidates.ts'
import { sharedWork } from './until-aborted.ts'

/** The run's lab DB discovery plus the sandbox-ruled engine executor its reads ride. */
export interface LabDbSnapshotBindingArgs {
  readonly exec: DbPlantExecutor
  /** The candidate connections beside every gap that left a candidate database undiscovered (never dropped). */
  readonly connections: (signal: AbortSignal) => Promise<KovoLabDbDiscovery>
  /** The run's lifetime: when set (and live), discovery starts at bind time instead of on the first read. */
  readonly prewarmSignal?: AbortSignal
}

interface Resolved {
  /** `provisional`: a transient gap stands, so a read its `plants` do not answer discovers again. */
  readonly kind: 'settled' | 'provisional'
  readonly plants: readonly {
    readonly plant: DbPlant
    readonly graph: DbSchemaGraph
    readonly tables: ReadonlySet<string>
  }[]
  /**
   * Candidates discovery could not reach (`<gap reason>: <detail>`), then those whose catalog introspection failed
   * (`<engine>: <error>`) and servers only an app login listed: a read no verified database answers (or every
   * read, when no candidate verified) refuses `database_unverified` naming them.
   */
  readonly skipped: readonly string[]
}

const errText = (err: unknown): string => (err instanceof Error ? err.message : String(err))

/** A row-free read of `tables` that names why it was refused (the one refusal shape every capture fails closed to). */
const refusedRead = (tables: readonly string[], reason: string): DbSnapshotReadOutcome => ({
  catalogDigest: '',
  tables,
  ownershipDigest: '',
  linkCatalog: null,
  softLinksBorn: 0,
  upkeep: [],
  capture: { kind: 'refused', reason },
  ownerProofs: new Map(),
  unresolvedParties: [],
})

/**
 * Every verified lab database holding a table (readable or not), by its index in `Resolved.plants`: a table-less sibling (PostgreSQL's
 * `postgres` maintenance database) holds no row, so no whole-DB read counts it.
 */
const tabledPlants = (resolved: Resolved): readonly CreatePlant[] =>
  resolved.plants.flatMap(({ plant, graph, tables }, plantIndex) =>
    tables.size === 0 && graph.unreadableTables.size === 0 ? [] : [{ plantIndex, plant, graph }],
  )

/** The refusal naming every skipped candidate: the one a read asks for may be among them. */
const unverifiedReason = (skipped: readonly string[]): string =>
  ['database_unverified', ...skipped].join('; ')

/** Why no verified database answers a read: never `unmatched` while an unverified candidate stands. */
const unansweredReason = ({ skipped }: Resolved): string =>
  skipped.length > 0 ? unverifiedReason(skipped) : 'lab_db_tables_unmatched'

/**
 * The ONE of `held` (the verified databases that answer a read), or why there is none: the one precedence of every
 * single-database read (unanswered, then ambiguous), whatever else was skipped.
 */
function onlyOf<T>(resolved: Resolved, held: readonly T[]): { readonly one: T } | string {
  const [one, ...more] = held
  if (one === undefined) return unansweredReason(resolved)
  return more.length > 0 ? 'lab_db_ambiguous' : { one }
}

/**
 * Whose servers a port reads. `live`: one may hold a database its app login cannot see, so an `app_login_only` listing
 * is a gap of every whole-lab read. `fork_clones`: each server holds only the databases its frozen `S_0` restored, and
 * every one of those is a connection of the fork, so that listing hides none (a clone's env attests no root password,
 * whatever the live server's does).
 */
type SnapshotServers = 'live' | 'fork_clones'

/** The gaps of a sibling listing that leave a database of `servers` unread. */
function listingGapsOf(servers: SnapshotServers, gaps: readonly LabDbGap[]): readonly LabDbGap[] {
  switch (servers) {
    case 'live':
      return gaps
    case 'fork_clones':
      return unlistedGaps(gaps)
    default:
      return assertNever(servers)
  }
}

/** Where a port's databases come from, and how the clients of its reads end. */
interface SnapshotSource {
  /** The databases a read asks. One keeps its `plantIndex` for the run. */
  readonly resolve: (signal: AbortSignal) => Promise<Resolved>
  /** The last resolution, settled or not: what a read its databases answer rides. `null`: none a read may ride. */
  readonly lastResolved: () => Resolved | null
  /** Every database there is now, whatever was resolved before. */
  readonly discoverAnew: (signal: AbortSignal) => Promise<Resolved>
  readonly drainSessions: DbSnapshotPortBound['drainSessions']
}
type DbSnapshotPortBound = Extract<DbSnapshotPort, { readonly kind: 'bound' }>

/** The bound snapshot port over the run's live lab databases (module doc). */
export const bindLabDbSnapshotPort = (args: LabDbSnapshotBindingArgs): DbSnapshotPort =>
  bindSnapshotPort(engineSource(args, 'live'))

/**
 * The bound snapshot port over one fork's own databases: `conns`, every one on a clone the fork owns. `gaps` names the
 * databases the fork left out: any of them refuses every whole-lab read, and no read of a verified table.
 */
export const bindForkDbSnapshotPort = (args: {
  readonly exec: DbPlantExecutor
  readonly conns: readonly DbConnection[]
  readonly gaps: readonly LabDbGap[]
}): DbSnapshotPort => {
  const { exec, conns, gaps } = args
  const connections = async (): Promise<KovoLabDbDiscovery> => ({ conns, gaps })
  return bindSnapshotPort(engineSource({ exec, connections }, 'fork_clones'))
}

/**
 * The bound snapshot port over one copy of an installed lab: the gate reads its rows, so no client of ours ever runs. Each
 * answer of the gate is used for one question of the port, and its rows then give back their room on the disk.
 */
export const bindLabCopySnapshotPort = (read: ReadLabCopy): DbSnapshotPort => {
  const plantsNow = labCopyPlants(read)
  // As of a live server: what its login sees is answered, and no read may claim the whole lab.
  const skippedOf = (everyDatabase: boolean): readonly string[] =>
    everyDatabase ? [] : ['app_login_only: the lab names no login that sees them all']
  const withRows = async <T>(ask: (port: DbSnapshotPortBound) => Promise<T>): Promise<T> => {
    const held: (() => Promise<void>)[] = []
    // Never shared or kept: an answer that began before a read was asked for may miss what the read is there to see.
    const resolve = async (signal: AbortSignal): Promise<Resolved> => {
      const { plants, everyDatabase, close } = await plantsNow(signal)
      held.push(close)
      return {
        kind: 'provisional',
        plants: plants.map(({ plant, graph }) => ({
          ...{ plant, graph, tables: new Set(graph.tables.keys()) },
        })),
        skipped: skippedOf(everyDatabase),
      }
    }
    const drainSessions = async (): Promise<void> => undefined
    try {
      const source = { resolve, lastResolved: () => null, discoverAnew: resolve, drainSessions }
      return await ask(bindSnapshotPort(source))
    } finally {
      await Promise.all(held.map(close => close()))
    }
  }
  return {
    kind: 'bound',
    capture: (...asked) => withRows(port => port.capture(...asked)),
    locate: (...asked) => withRows(port => port.locate(...asked)),
    captureScope: (...asked) => withRows(port => port.captureScope(...asked)),
    digestScope: (...asked) => withRows(port => port.digestScope(...asked)),
    drainSessions: async () => undefined,
    locateAddressedRows: (...asked) => withRows(port => port.locateAddressedRows(...asked)),
    scanGrantRows: (...asked) => withRows(port => port.scanGrantRows(...asked)),
    locateOwnedRows: (...asked) => withRows(port => port.locateOwnedRows(...asked)),
    capturePlant: (...asked) => withRows(port => port.capturePlant(...asked)),
    streamScope: async signal => {
      const refused = (reason: string) => ({ kind: 'refused', reason }) as const
      try {
        // These rows are read later too: they go with the copy.
        const { plants, everyDatabase } = await plantsNow(signal)
        const skipped = skippedOf(everyDatabase)
        if (skipped.length > 0) return refused(unverifiedReason(skipped))
        const unreadable = plants.flatMap(({ graph }) => unreadableTablesOf(graph) ?? [])
        const [first] = unreadable
        if (first !== undefined) return refused(first)
        const tabled = plants.flatMap((plant, at) =>
          plant.graph.tables.size === 0 ? [] : [{ ...plant, plantIndex: at }],
        )
        if (tabled.length === 0) return refused('lab_db_tables_unmatched')
        return {
          kind: 'complete',
          plants: tabled.map(({ plantIndex, graph, observed }) => ({
            ...{ plantIndex, rows: () => observed(signal) },
            isKeyed: table => graph.tables.get(table)?.primaryKey.length !== 0,
            hasUnread: [...graph.tables.values()].some(({ columns }) => columns.size === 0),
            uniqueColumns: soleUniqueColumnsOf(graph),
          })),
        }
      } catch (err) {
        if (signal.aborted) return { kind: 'truncated', cause: 'read_aborted' }
        return refused(`read_failed: ${errText(err)}`)
      }
    },
  }
}

/** The databases an engine client reaches. */
function engineSource(args: LabDbSnapshotBindingArgs, servers: SnapshotServers): SnapshotSource {
  /** One discovery; `verified` holds every database verified so far, in `plantIndex` order, and only ever grows. */
  const discover = async (
    signal: AbortSignal,
    verified: Map<string, VerifiedDbCandidate>,
  ): Promise<Resolved> => {
    signal.throwIfAborted()
    const found = await args.connections(signal)
    const candidates = await surveyDbCandidates(found.conns, args.exec, signal, verified)
    // Every verified DB server's sibling databases too (an app schema outside the image's default database); a verified
    // server whose databases cannot all be read is a failed discovery, so a table there never hides an ambiguous match.
    // A live one listed by its app login only still answers what that login sees, beside a gap that refuses whole-lab reads.
    const verifiedConns = candidates.flatMap(c => (c.kind === 'verified' ? [c.conn] : []))
    const expanded = await expandServerSiblingDatabases(verifiedConns, args.exec, signal)
    const unlisted = unlistedGaps(expanded.gaps)
    if (unlisted.length > 0) throw new Error(unlisted.map(g => g.detail).join('; '))
    const surveyed = new Set(candidates.map(c => connKey(c.conn)))
    const siblings = await Promise.all(
      expanded.conns
        .filter(conn => !surveyed.has(connKey(conn)))
        .map(conn => verified.get(connKey(conn)) ?? introspectCandidate(conn, args.exec, signal)),
    )
    // An abandoned discovery never grows `verified` beside the one that replaced it.
    signal.throwIfAborted()
    const all = [...candidates, ...siblings]
    for (const c of all)
      if (c.kind === 'verified' && !verified.has(connKey(c.conn))) verified.set(connKey(c.conn), c)
    const silent = all.flatMap(c => (c.kind === 'skipped' ? [c.gap] : []))
    const named = [...found.gaps, ...listingGapsOf(servers, expanded.gaps)]
    const isTransient = (gap: LabDbGap): boolean => gap.permanence === 'transient'
    return {
      kind: [...named, ...silent].some(isTransient) ? 'provisional' : 'settled',
      plants: [...verified.values()].map(({ plant, graph }) => ({
        plant,
        graph,
        tables: new Set(graph.tables.keys()),
      })),
      skipped: [
        ...named
          .filter(isUnreadDb)
          .map(g => redactSecrets(`${g.reason}: ${g.detail}`, found.conns)),
        ...silent.map(g => g.detail),
      ],
    }
  }
  const runVerified = new Map<string, VerifiedDbCandidate>()
  let last: Resolved | null = null
  const resolve = sharedWork(
    async signal => (last = await discover(signal, runVerified)),
    resolved => resolved.kind === 'settled',
  )
  // A failed or provisional prewarm is not cached (`sharedWork`): the first read retries discovery and names its failure.
  const prewarm = args.prewarmSignal
  if (prewarm !== undefined && !prewarm.aborted) resolve(prewarm).then(undefined, () => undefined)
  return {
    resolve,
    lastResolved: () => last,
    discoverAnew: signal => discover(signal, new Map()),
    drainSessions: scope => drainReadSessions(args.exec, scope),
  }
}

/** By table, the columns the catalog declares unique on their own: never one column of a composite key. */
const soleUniqueColumnsOf = (graph: DbSchemaGraph): ReadonlyMap<string, readonly string[]> =>
  new Map(
    [...graph.tables].map(([table, { uniqueKeys }]) => [
      table,
      uniqueKeys.flatMap(k => (k.length === 1 ? k : [])),
    ]),
  )

function bindSnapshotPort({
  resolve,
  lastResolved,
  discoverAnew,
  drainSessions,
}: SnapshotSource): DbSnapshotPortBound {
  const unverified = 'database_unverified'
  type Failed = { readonly kind: 'refused'; readonly reason: string } | { readonly kind: 'aborted' }
  /** The run's lab databases, resolved under the read's own signal (a failed discovery is a named refusal). */
  const resolvedUnder = async (
    signal: AbortSignal,
    from: (signal: AbortSignal) => Promise<Resolved> = resolve,
  ): Promise<{ readonly kind: 'resolved'; readonly resolved: Resolved } | Failed> => {
    try {
      return { kind: 'resolved', resolved: await from(signal) }
    } catch (err) {
      if (signal.aborted) return { kind: 'aborted' }
      return { kind: 'refused', reason: `lab_db_discovery_failed: ${errText(err)}` }
    }
  }
  /** The databases verified so far when they answer the read (`answers`), else the run's, resolved again. */
  const resolvedFor = async (signal: AbortSignal, answers: (resolved: Resolved) => boolean) => {
    const last = lastResolved()
    return last !== null && !signal.aborted && answers(last)
      ? ({ kind: 'resolved', resolved: last } as const)
      : resolvedUnder(signal)
  }
  /** A failed resolution as a row-free read. */
  const failedRead = (f: Failed) =>
    f.kind === 'refused' ? f : ({ kind: 'truncated', cause: 'read_aborted' } as const)
  /** A failed resolution as a row-free capture of `tables`. */
  const failedCapture = (tables: readonly string[], f: Failed): DbSnapshotReadOutcome =>
    f.kind === 'refused'
      ? refusedRead(tables, f.reason)
      : { ...refusedRead(tables, ''), capture: { kind: 'truncated', cause: 'read_aborted' } }
  /** Every tabled database, or why the lab cannot be read whole (none, or a candidate left unverified). */
  const everyPlant = async (
    signal: AbortSignal,
  ): Promise<{ readonly kind: 'plants'; readonly plants: readonly CreatePlant[] } | Failed> => {
    const r = await resolvedUnder(signal)
    if (r.kind !== 'resolved') return r
    if (r.resolved.skipped.length > 0)
      return { kind: 'refused', reason: unverifiedReason(r.resolved.skipped) }
    const plants = tabledPlants(r.resolved)
    if (plants.length > 0) return { kind: 'plants', plants }
    return { kind: 'refused', reason: unansweredReason(r.resolved) }
  }
  // P40: host-only, never sealed, so EVERY verified database is digested (no row ceiling, no ONE-DB rule); a skipped
  // candidate (it may be the one the app writes) still attests nothing. The discovery is the digest's own, never the
  // run's: a table or database a round created is a change too, never one hidden behind the first read's catalog.
  const digestScope = scopeDigester(async signal => {
    const r = await resolvedUnder(signal, discoverAnew)
    if (r.kind === 'aborted') return unattestedDigest('read_aborted', 'lab_db_discovery')
    if (r.kind === 'refused') return unattestedDigest('lab_db_discovery_failed', r.reason)
    const { skipped, plants } = r.resolved
    if (skipped.length > 0) return unattestedDigest('database_unverified', skipped.join('; '))
    if (tabledPlants(r.resolved).length === 0)
      return unattestedDigest('lab_db_tables_unmatched', '')
    return plants.map(({ plant, graph }, plantIndex) => ({ plantIndex, plant, graph }))
  })
  // KU-3: every row of every tabled lab database, each its own read. One that is not read whole, or a skipped
  // candidate (it may be the one the app writes), refuses them all. Keyless rows ride beside the keyed ones: a
  // database whose keyless tables were not read has no entry, for the reader that needs them to refuse.
  const captureScope = async (signal: AbortSignal): Promise<DbScopeRead> => {
    const r = await everyPlant(signal)
    if (r.kind !== 'plants') return failedRead(r)
    const reads = await Promise.all(
      r.plants.map(p => captureDbScopeWithKeyless(p.plant, p.graph, signal)),
    )
    const byPlant = new Map<number, DbSnapshotReadOutcome>()
    const keylessByPlant = new Map<number, readonly DbRowObservation[]>()
    for (const [i, read] of reads.entries()) {
      if (read.kind !== 'read') return read
      const { plantIndex } = r.plants[i]!
      byPlant.set(plantIndex, read.keyed)
      if (read.keyless.kind === 'complete') keylessByPlant.set(plantIndex, read.keyless.rows)
    }
    const uniqueColumnsByPlant = new Map(
      r.plants.map(p => [p.plantIndex, soleUniqueColumnsOf(p.graph)] as const),
    )
    return { kind: 'complete', byPlant, keylessByPlant, uniqueColumnsByPlant }
  }
  return {
    kind: 'bound',
    capture: async (targets, ownership, signal): Promise<DbSnapshotReadOutcome> => {
      const tables = [...new Set(targets.map(t => t.table))].sort()
      const holding = ({ plants }: Resolved) =>
        plants.filter(p => tables.every(t => p.tables.has(t)))
      const r = await resolvedFor(signal, last => holding(last).length > 0)
      if (r.kind !== 'resolved') return failedCapture(tables, r)
      const only = onlyOf(r.resolved, holding(r.resolved))
      if (typeof only === 'string') return refusedRead(tables, only)
      return captureDbRowSnapshot(only.one.plant, targets, ownership, signal, only.one.graph)
    },
    captureScope,
    streamScope: async signal => scopeRowsOf(await captureScope(signal)),
    digestScope,
    drainSessions,
    locateAddressedRows: async (pks, signal): Promise<AddressedRows> => {
      const r = await everyPlant(signal)
      return r.kind === 'plants' ? locateAddressedRowsAll(r.plants, pks, signal) : failedRead(r)
    },
    scanGrantRows: async (plantIndex, signal): Promise<GrantScan> => {
      const r = await everyPlant(signal)
      return r.kind === 'plants' ? scanGrantRowsOf(r.plants, plantIndex, signal) : failedRead(r)
    },
    locateOwnedRows: async (at, ownership, signal): Promise<OwnedRowKeys> => {
      const holding = ({ plants }: Resolved) =>
        plants.filter(
          (p, i) =>
            p.tables.has(at.table) && (at.plant.kind === 'by_tables' || i === at.plant.plantIndex),
        )
      const r = await resolvedFor(signal, last => holding(last).length > 0)
      if (r.kind !== 'resolved') return failedRead(r)
      const only = onlyOf(r.resolved, holding(r.resolved))
      if (typeof only === 'string') return { kind: 'refused', reason: only }
      return locateOwnedRowKeys(only.one.plant, only.one.graph, at, ownership, signal)
    },
    // The index stays valid for the run: a later discovery only appends databases (`discover`).
    capturePlant: async (
      plantIndex,
      targets,
      ownership,
      signal,
    ): Promise<DbSnapshotReadOutcome> => {
      const tables = [...new Set(targets.map(t => t.table))].sort()
      // Each table is in this database, or known to be in another.
      const r = await resolvedFor(signal, ({ plants }) => {
        const here = plants[plantIndex]
        const isKnown = (table: string): boolean =>
          here?.graph.unreadableTables.has(table) === true || plants.some(p => p.tables.has(table))
        return here !== undefined && tables.every(isKnown)
      })
      if (r.kind !== 'resolved') return failedCapture(tables, r)
      const at = r.resolved.plants[plantIndex]
      if (at === undefined) return refusedRead(tables, 'lab_db_plant_unknown')
      // A table this database may hold unread stays asked for, so the capture refuses it by name.
      const elsewhere = (table: string): boolean =>
        !at.tables.has(table) &&
        !at.graph.unreadableTables.has(table) &&
        r.resolved.plants.some(p => p.tables.has(table))
      const here = targets.filter(t => !elsewhere(t.table))
      if (here.length === 0) return refusedRead(tables, 'lab_db_tables_unmatched')
      return captureDbRowSnapshot(at.plant, here, ownership, signal, at.graph)
    },
    locate: async (canaries, ownership, signal, cells): Promise<readonly CanaryLocation[]> => {
      const isAbsent = (at: CanaryLocation): boolean =>
        at.kind === 'refused' && at.reason === 'row_absent'
      // What the databases verified so far hold: a later failure takes back none of it. Over no database yet, only a
      // plaintext with no token to search for (`canary_untokened`) is settled; when all are, no database is discovered.
      let found: readonly CanaryLocation[] = await locateDbCanaries(
        [],
        canaries,
        ownership,
        signal,
        cells,
      )
      if (!found.some(isAbsent)) return found
      // Every refusal here fails closed with its cause named (`detail`), never an erased exception.
      const all = (detail: string) =>
        canaries.map((_, i): CanaryLocation => {
          const at = found[i]
          if (at !== undefined && !isAbsent(at)) return at
          return { kind: 'refused', reason: unverified, detail }
        })
      // A canary no verified database holds stays `row_absent` of those databases: an unverified auxiliary candidate
      // never relabels a verified database's answer (the skipped candidates are named on `capture` refusals).
      const locateIn = ({ plants }: Resolved) =>
        locateDbCanaries(
          plants.map(p => p.plant),
          canaries,
          ownership,
          signal,
          cells,
          plants.map(p => p.graph),
        )
      // A read failure leaves no location provable (fail closed), naming the failure; an aborted read (the
      // settlement clock) is named as such, still arming nothing.
      const failed = (err: unknown) =>
        all(`${signal.aborted ? 'locate_aborted' : 'lab_db_locate_failed'}: ${errText(err)}`)
      const last = signal.aborted ? null : lastResolved()
      if (last !== null && last.plants.length > 0) {
        try {
          found = await locateIn(last)
        } catch (err) {
          return failed(err)
        }
        if (!found.some(isAbsent)) return found
      }
      let resolved: Resolved
      try {
        resolved = await resolve(signal)
      } catch (err) {
        if (signal.aborted) return all(`locate_aborted: lab_db_discovery: ${errText(err)}`)
        return all(`lab_db_discovery_failed: ${errText(err)}`)
      }
      if (resolved.plants.length === 0)
        return all(
          resolved.skipped.length > 0 ? resolved.skipped.join('; ') : LAB_DB_NONE_REACHABLE,
        )
      // Databases are only ever appended: as many as before are the same ones, already read.
      if (resolved.plants.length === last?.plants.length) return found
      try {
        return await locateIn(resolved)
      } catch (err) {
        return failed(err)
      }
    },
  }
}
