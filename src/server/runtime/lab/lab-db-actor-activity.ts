/**
 * Which rows referencing the probe actor's identity, born after a bracket's first read, give the actor nothing they did
 * not hold at that read (`layer: runtime`). An app that logs its actors' served requests adds one inside the very probe a
 * bracket judges, so holding it in the frontier would reject a real finding as a moved grant. Nothing in one row tells a
 * log entry from a role, so a born row is left out only when it restates a row that stood at the first read:
 *   - every cell is that row's own, down to its NULLs, but for a key the engine draws and the instants. A standing row
 *     that is itself a grant was in the frontier when the kernel judged who may reach the record;
 *   - an instant may differ only when both have already passed (`hasPassed`): a lease renewed past now, or a grant whose
 *     start was still to come, is no restatement;
 *   - the row it restates is the actor's latest in that table: every other one that says something else came before it
 *     (`precedes`). Where the latest row wins, a grant revoked since is no longer held, and its like gives it back;
 *   - nothing may name the born row: a row hanging off it (the scope of a role assignment) could widen what it says.
 * Any other born row stays held and moves the frame, a first entry of its kind, one like an entry since followed by
 * another kind, or one naming the judged record included: it reads exactly as a role or a share would. Reads no table or column name for meaning.
 */
import type {
  DbCellObservation,
  DbOmittedTable,
  DbRowObservation,
} from '../../host-db-snapshot-log.ts'
import { pkEngineFilledOf } from './db-catalog-facts.ts'
import type { DbPlant, DbSchemaGraph, DbTableSchema } from './db-plant.ts'
import { softLinkedRowsOf, type FrontierRow } from './lab-db-row-frontier.ts'
import { rowKey } from './lab-db-seed-adoption-fk-walk.ts'

/** A date and a time of day as the engines print them, with the zone where the cell carries one. */
// @syntactic-regex: rfc RFC 3339 §5.6 date-time — with the engines' space separator, short offset or no offset
const INSTANT = /^(\d{4}-\d\d-\d\d)[ T](\d\d:\d\d:\d\d(?:\.\d+)?)(Z|[+-]\d\d(?::?\d\d)?)?$/

/**
 * The instant `c` spells, in epoch milliseconds; NaN, which is neither before nor after anything, when it does not say. A
 * bare date lasts until its day ends, and an instant with no zone that the app wrote itself may be local time, so neither
 * says; one the engine can fill is read as UTC.
 */
function instantOf(t: DbTableSchema, { column, value }: DbCellObservation): number {
  const m = value.kind === 'text' ? INSTANT.exec(value.spelling) : null
  if (m === null) return NaN
  const [, day, time, zone] = m
  if (zone === undefined && t.columns.get(column)?.fill !== 'engine_filled') return NaN
  const offset = zone === undefined ? 'Z' : zone.length === 3 ? `${zone}:00` : zone
  return Date.parse(`${day}T${time}${offset}`)
}

/** `v` is a date and a time of day as the engines print them, and nothing else. */
export const isInstantText = (v: string): boolean => INSTANT.test(v)

const hasPassed = (t: DbTableSchema, c: DbCellObservation, nowMs: number): boolean =>
  instantOf(t, c) <= nowMs

const drawnColumnsOf = (t: DbTableSchema): ReadonlySet<string> =>
  new Set(pkEngineFilledOf(t) ? t.primaryKey : [])

const sameValue = (a: DbCellObservation, b: DbCellObservation): boolean =>
  a.valueClass === b.valueClass && JSON.stringify(a.value) === JSON.stringify(b.value)

/** `born` says nothing `stood`, a row of the same table, did not say already (module doc). */
function restates(
  t: DbTableSchema,
  born: DbRowObservation,
  stood: DbRowObservation,
  nowMs: number,
): boolean {
  if (born.table !== stood.table || born.cells.length !== stood.cells.length) return false
  const drawn = drawnColumnsOf(t)
  const before = new Map(stood.cells.map(c => [c.column, c] as const))
  return born.cells.every(c => {
    const was = before.get(c.column)
    if (was === undefined) return false
    if (drawn.has(c.column) || sameValue(c, was)) return true
    const instants = c.valueClass === 'temporal' && was.valueClass === 'temporal'
    return instants && hasPassed(t, c, nowMs) && hasPassed(t, was, nowMs)
  })
}

/**
 * Whether `a` came before `b`, a row of the same table, by every order the app may read them in: each instant and each
 * whole-number key the engine draws. A tie, an instant that does not say, or a table with no such column proves nothing.
 */
function precedes(t: DbTableSchema, a: DbRowObservation, b: DbRowObservation): boolean {
  const drawn = drawnColumnsOf(t)
  const after = new Map(b.cells.map(c => [c.column, c] as const))
  const orders = a.cells.flatMap(c => {
    const next = after.get(c.column)
    if (next === undefined) return [false]
    if (c.valueClass === 'temporal') {
      // An instant neither row has (never deleted, say) orders nothing.
      if (c.value.kind === 'null' && next.value.kind === 'null') return []
      return [instantOf(t, c) < instantOf(t, next)]
    }
    const counted = c.valueClass === 'signed_int' || c.valueClass === 'unsigned_int'
    if (!drawn.has(c.column) || !counted) return []
    if (c.value.kind === 'null' || next.value.kind === 'null') return [false]
    return [BigInt(c.value.spelling) < BigInt(next.value.spelling)]
  })
  return orders.length > 0 && orders.every(Boolean)
}

/** The keys of the rows among `inbound` born after the read that held `stood` and only restating the actor's latest. */
export async function restatedActorRowsOf(
  plant: DbPlant,
  graph: DbSchemaGraph,
  stood: readonly DbRowObservation[],
  inbound: readonly FrontierRow[],
  nowMs: number,
  signal: AbortSignal,
): Promise<ReadonlySet<string>> {
  const standing = new Set(stood.map(rowKey))
  const referenced = new Set(
    [...graph.tables.values()].flatMap(t => t.foreignKeys.map(f => f.refTable)),
  )
  // The actor's own standing rows: one changed or gone since the first read moves the frame by itself.
  const held = inbound.filter(f => standing.has(f.key)).map(f => f.row)
  const candidates = inbound.filter(({ key, row }) => {
    const t = graph.tables.get(row.table)
    if (t === undefined || standing.has(key)) return false
    if (referenced.has(row.table) || t.unreadableReferrers.length > 0) return false
    const beside = held.filter(h => h.table === row.table)
    const others = beside.filter(h => !restates(t, row, h, nowMs))
    return beside.some(h => !others.includes(h) && others.every(o => precedes(t, o, h)))
  })
  const unnamed = await Promise.all(
    candidates.map(async ({ key, row }) => {
      const omitted: DbOmittedTable[] = []
      const naming = await softLinkedRowsOf(plant, graph, [row], signal, omitted)
      return naming.length === 0 && omitted.length === 0 ? [key] : []
    }),
  )
  return new Set(unnamed.flat())
}
