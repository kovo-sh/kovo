/**
 * P40 S1: the digest-only whole-lab read (`layer: runtime`) behind `DbSnapshotPort.digestScope`, the warm explore
 * fork's DB read-back (`prove-explore-fork-warm.ts`). It answers ONE question, "is every row of every verified lab
 * database as it was?", so it keeps no row: each table's rows fold straight into one incremental SHA-256 and are
 * dropped, no `DbRowObservation` is built, and nothing it reads is ever sealed into a host fact or a KIS capsule.
 * So the sealed capture's ONE-database rule does not apply (that names the database a sealed row claim cites): EVERY
 * tabled verified database is read, each in its own `REPEATABLE READ READ ONLY` transaction (`DbPlant.readSnapshot`), and digested in plant order.
 *
 * Every catalog table is in scope, keyed or not: each table's rows are digested as the sorted multiset of their
 * lossless cell forms (`DbPlant.scanDigestRows`), so a keyless table, a repeated row, a cell changing only its storage
 * class or an engine's unordered scan never leaves a change unseen nor makes an unchanged database read as changed. A
 * table the session may not read could change unseen, so it refuses the digest. Any failed read (aborted, unopened, refused,
 * short) attests nothing, with its typed reason (`DbScopeDigestRefusal`) and the engine's own error text (`detail`).
 */
import { createHash } from 'node:crypto'
import { unreadableTablesOf } from './db-plant-reads.ts'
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

/** Every row of every verified lab database, as one digest (`attested`), or why the read attests nothing. */
export type DbScopeDigest =
  | { readonly kind: 'attested'; readonly digest: string }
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

type PlantFold = { readonly kind: 'folded'; readonly digest: string } | Unattested

/** One database's digest: every table folded inside ONE read-only transaction (never throws). */
async function foldPlant(
  { plantIndex, plant, graph }: CreatePlant,
  signal: AbortSignal,
): Promise<PlantFold> {
  const unreadable = unreadableTablesOf(graph)
  if (unreadable !== null) return unattestedDigest('scan_refused', unreadable)
  const scans: { table: string; columns: [string, ...string[]] }[] = []
  for (const table of [...graph.tables.keys()].sort()) {
    const [first, ...rest] = [...graph.tables.get(table)!.columns.keys()].sort()
    if (first === undefined) return unattestedDigest('scan_refused', `no_columns:${table}`)
    scans.push({ table, columns: [first, ...rest] })
  }
  const fold = async (): Promise<PlantFold> => {
    const outs = await plant.readSnapshot(signal, view => view.scanDigestRows(scans, signal))
    if (outs.length !== scans.length)
      return unattestedDigest('count_mismatch', `${outs.length}/${scans.length}`)
    const hash = createHash('sha256').update(`${JSON.stringify(['lab_db', plantIndex])}\n`)
    for (const [i, scan] of scans.entries()) {
      const out = outs[i]!
      if (out.kind === 'refused')
        return unattestedDigest('scan_refused', `${out.reason}:${scan.table}`)
      hash.update(`${JSON.stringify([scan.table, scan.columns, out.rows.length])}\n`)
      // A JSON row text never holds a raw newline, so the newline-joined sorted multiset is unambiguous.
      for (const row of out.rows.map(r => JSON.stringify(r)).sort()) hash.update(`${row}\n`)
    }
    return { kind: 'folded', digest: hash.digest('hex') }
  }
  try {
    return await fold()
  } catch (err) {
    return unattestedDigest(signal.aborted ? 'read_aborted' : 'read_failed', errText(err))
  }
}

/** The digest of every row of every one of `plants` (module doc); the first failed database's reason otherwise. */
export async function digestDbScope(
  plants: readonly CreatePlant[],
  signal: AbortSignal,
): Promise<DbScopeDigest> {
  const folds = await Promise.all(plants.map(p => foldPlant(p, signal)))
  const whole = createHash('sha256')
  for (const fold of folds) {
    if (fold.kind !== 'folded') return fold
    whole.update(`${fold.digest}\n`)
  }
  return { kind: 'attested', digest: whole.digest('hex') }
}
