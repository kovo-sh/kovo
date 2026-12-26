/**
 * P40 S1: the digest-only whole-lab read (`layer: runtime`) behind `DbSnapshotPort.digestScope`, the warm explore
 * fork's DB read-back (`prove-explore-fork-warm.ts`). It answers ONE question, "is every verified lab database as it
 * was: its rows, its key counters, its declared catalog?", so it keeps no row: each table's rows fold straight into one
 * incremental SHA-256 and are dropped, no `DbRowObservation` is built, and nothing it reads is ever sealed into a host
 * fact or a KIS capsule. So the sealed capture's ONE-database rule does not apply (that names the database a sealed row
 * claim cites): EVERY verified database is read (a table-less one for its catalog: a round may create its first table),
 * each in its own read-only snapshot transaction (`DbPlant.readSnapshot`), and digested in plant order.
 *
 * Every catalog table is in scope, keyed or not: each table's rows are digested as the sorted multiset of their
 * lossless cell forms (`DbPlant.scanDigestRows`), so a keyless table, a repeated row, a cell changing only its storage
 * class or an engine's unordered scan never leaves a change unseen nor makes an unchanged database read as changed. A
 * table or a sequence the session may not read could change unseen, so it refuses the digest. Any failed read (aborted,
 * unopened, refused, short) attests nothing, with its typed reason (`DbScopeDigestRefusal`) and the engine's own error
 * text (`detail`).
 */
import { createHash } from 'node:crypto'
import { unreadableTablesOf } from './db-plant-reads.ts'
import type { DbPlant, DbSchemaGraph } from './db-plant.ts'
import type { CreatePlant } from './db-row-create-scan.ts'

/** Why a whole-lab digest attests nothing: one typed reason per failure class, never collapsed into one. */
export type DbScopeDigestRefusal =
  | 'lab_db_discovery_failed'
  | 'database_unverified'
  | 'lab_db_tables_unmatched'
  | 'read_aborted'
  | 'read_failed'
  | 'scan_refused'
  | 'count_mismatch'

/** Every verified lab database as one digest (`attested`), or why the read attests nothing. */
export type DbScopeDigest =
  | {
      readonly kind: 'attested'
      readonly digest: string
      /** Whether this read introspected every catalog, or reused graphs whose catalog it proved unchanged. */
      readonly catalog: 'introspected' | 'cached'
    }
  | {
      readonly kind: 'unattested'
      readonly reason: DbScopeDigestRefusal
      /** The failure's own text (the engine error, the skipped candidates, the refused table); `''`: none. */
      readonly detail: string
    }

type Unattested = Extract<DbScopeDigest, { readonly kind: 'unattested' }>

/** A digest that attests nothing, for `reason`. */
export const unattestedDigest = (reason: DbScopeDigestRefusal, detail: string): Unattested => ({
  kind: 'unattested',
  reason,
  detail,
})

const errText = (err: unknown): string => (err instanceof Error ? err.message : String(err))

/** Which schema graph names the tables a read folds. */
export type DigestGraphs =
  /** Introspected inside the read's own transaction, so it is the catalog the digest hashes. */
  | 'in_snapshot'
  /** The caller's: only sound once the read's `catalog` equals the one those graphs were read under. */
  | 'given'

/** One whole read: its digest, the hash of every catalog alone, and the plants under the graphs it used. */
export type WholeDbRead =
  | {
      readonly kind: 'attested'
      readonly digest: string
      readonly catalog: string
      readonly plants: readonly CreatePlant[]
    }
  | Unattested

type PlantFold =
  | {
      readonly kind: 'folded'
      readonly digest: string
      readonly catalog: string
      readonly plant: CreatePlant
    }
  | Unattested

const sha256 = (text: string): string => createHash('sha256').update(text).digest('hex')

type DigestScan = { readonly table: string; readonly columns: [string, ...string[]] }

/** Every table of `graph` and its columns, in one fixed order, or why the graph cannot be read whole. */
function scansOf(graph: DbSchemaGraph): readonly DigestScan[] | Unattested {
  const unreadable = unreadableTablesOf(graph)
  if (unreadable !== null) return unattestedDigest('scan_refused', unreadable)
  const scans: DigestScan[] = []
  for (const table of [...graph.tables.keys()].sort()) {
    const [first, ...rest] = [...graph.tables.get(table)!.columns.keys()].sort()
    if (first === undefined) return unattestedDigest('scan_refused', `no_columns:${table}`)
    scans.push({ table, columns: [first, ...rest] })
  }
  return scans
}

/** One database's digest: its catalog, counters and every table folded inside ONE read-only transaction (never throws). */
async function foldPlant(
  given: CreatePlant,
  graphs: DigestGraphs,
  signal: AbortSignal,
): Promise<PlantFold> {
  const { plantIndex, plant } = given
  const fold = async (view: DbPlant): Promise<PlantFold> => {
    const graph = graphs === 'given' ? given.graph : await view.introspect(signal)
    const scans = scansOf(graph)
    if ('kind' in scans) return scans
    const outs = await view.scanDigestRows(scans, signal)
    if (outs.length !== scans.length)
      return unattestedDigest('count_mismatch', `${outs.length}/${scans.length}`)
    // After the rows: InnoDB answers a table's stale `AUTO_INCREMENT` until something opened it since the server started.
    const state = await view.catalogState(signal)
    if (state.kind === 'refused')
      return unattestedDigest('scan_refused', `unreadable_sequence:${state.unreadableCounter}`)
    const catalog = sha256(state.ddl)
    const hash = createHash('sha256').update(`${JSON.stringify(['lab_db', plantIndex])}\n`)
    hash.update(`${JSON.stringify(['catalog', catalog, 'counters', sha256(state.counters)])}\n`)
    for (const [i, scan] of scans.entries()) {
      const out = outs[i]!
      if (out.kind === 'refused')
        return unattestedDigest('scan_refused', `${out.reason}:${scan.table}`)
      hash.update(`${JSON.stringify([scan.table, scan.columns, out.rows.length])}\n`)
      // A JSON row text never holds a raw newline, so the newline-joined sorted multiset is unambiguous.
      for (const row of out.rows.map(r => JSON.stringify(r)).sort()) hash.update(`${row}\n`)
    }
    const read = { plantIndex, plant, graph }
    return { kind: 'folded', digest: hash.digest('hex'), catalog, plant: read }
  }
  try {
    return await plant.readSnapshot(signal, fold)
  } catch (err) {
    return unattestedDigest(signal.aborted ? 'read_aborted' : 'read_failed', errText(err))
  }
}

/** One whole read of every one of `plants` (module doc); the first failed database's reason otherwise. */
export async function readDbScope(
  plants: readonly CreatePlant[],
  graphs: DigestGraphs,
  signal: AbortSignal,
): Promise<WholeDbRead> {
  const folds = await Promise.all(plants.map(p => foldPlant(p, graphs, signal)))
  const read: CreatePlant[] = []
  const [whole, catalog] = [createHash('sha256'), createHash('sha256')]
  for (const fold of folds) {
    if (fold.kind !== 'folded') return fold
    whole.update(`${fold.digest}\n`)
    catalog.update(`${fold.catalog}\n`)
    read.push(fold.plant)
  }
  return {
    ...{ kind: 'attested', digest: whole.digest('hex') },
    ...{ catalog: catalog.digest('hex'), plants: read },
  }
}

/** The catalog a scope's last whole read ran under: its plants and the hash that proves their graphs still hold. */
type KnownCatalog = Pick<Extract<WholeDbRead, { kind: 'attested' }>, 'catalog' | 'plants'>

/**
 * `DbSnapshotPort.digestScope` over the databases `discover` finds. A later digest reads under the kept graphs and
 * stands only when every catalog it hashed is the kept one (each server's own list of databases included); anything
 * else, a read a dropped table failed too, discovers and introspects afresh.
 */
export function scopeDigester(
  discover: (signal: AbortSignal) => Promise<readonly CreatePlant[] | Unattested>,
): (signal: AbortSignal) => Promise<DbScopeDigest> {
  let known: KnownCatalog | null = null
  const aborted = (signal: AbortSignal): Unattested =>
    unattestedDigest('read_aborted', errText(signal.reason))
  return async signal => {
    if (signal.aborted) return aborted(signal)
    if (known !== null) {
      const { catalog, plants } = known
      const read = await readDbScope(plants, 'given', signal)
      if (read.kind === 'attested' && read.catalog === catalog)
        return { kind: 'attested', digest: read.digest, catalog: 'cached' }
      if (signal.aborted) return aborted(signal)
      known = null
    }
    const plants = await discover(signal)
    if ('kind' in plants) return plants
    const read = await readDbScope(plants, 'in_snapshot', signal)
    if (read.kind !== 'attested') return read
    known = { catalog: read.catalog, plants: read.plants }
    return { kind: 'attested', digest: read.digest, catalog: 'introspected' }
  }
}
