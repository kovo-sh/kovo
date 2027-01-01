/**
 * Which rows naming a bracket's judged row with no FK declared for it (`softLinkedRowsOf`) can only be the app's own
 * upkeep of that row (`layer: runtime`): a search copy, a revision counter. An app moves one inside the very write a
 * bracket judges, so holding it in the frontier would reject a real finding as a moved grant. A row is left out only when
 * nothing in it can name the actor or a group of theirs:
 *   - it holds no declared reference: a row sharing a parent with the judged one is in the frontier by that key anyway;
 *   - every other text is the judged row's key or a copy of one of its cells. Any text of its own keeps the row held: a
 *     grantee's name, a group's (known to the lab or only to an identity provider), a list, a token, a role;
 *   - a number of its own is a revision count or a group only an identity provider knows, and no single read tells which.
 *     Such a row is left out on watch (`UpkeepRow.counts`): every later read must find it unchanged, or with every such
 *     number advanced in place, as a count is and a group's name never is (`upkeepStands`). A row gone, or changed around
 *     a number that stayed, may be a grant the write consumed: the read is refused. The judged row's key held once, and a
 *     number its same-named column holds too, are no number of its own;
 *   - no number, copy or engine-drawn key of it stands in a row naming the actor (their identity rows, the rows
 *     referencing or spelling one of those rows' keys, or a unique cell of one). A group reached through a further
 *     container is not seen, as everywhere in this frontier (`lab-db-row-frontier.ts`).
 * A row left out may still open the judged row to everybody; the kernel's third-tenant denial rules that out. Every doubt
 * (an unresolved actor, an unread table, a composite key) holds the row. Reads no table or column name for meaning.
 */
import { compositePkComponents } from '../../core/ids/custody-ids.ts'
import type {
  DbCellObservation,
  DbOmittedTable,
  DbRowObservation,
} from '../../host-db-snapshot-log.ts'
import {
  joinFold,
  joinsThrough,
  mayName,
  mayReference,
  undeclaredReferenceColumnsOf,
} from './db-catalog-facts.ts'
import type { DbPlant, DbRowRef, DbSchemaGraph } from './db-plant.ts'
import { softLinkedRowsOf, type FrontierRow } from './lab-db-row-frontier.ts'
import { rowKey } from './lab-db-seed-adoption-fk-walk.ts'

/** The judged row as the capture read it. */
export interface JudgedCells {
  readonly target: DbRowRef
  readonly cells: ReadonlyMap<string, string | null>
}

/**
 * One row a bracket's first read left out as upkeep, and its columns holding a number of its own (module doc). Naming its
 * every column, key included, lets the row only stand still (`coincidentActorRowsOf`): no key counts up in place.
 */
export interface UpkeepRow {
  readonly row: DbRowObservation
  readonly counts: readonly string[]
}

/** The actor's identity rows, as keys and as read, and the rows referencing them (`inboundRowsOf`). */
export interface ActorRows {
  readonly refs: readonly DbRowRef[]
  readonly identity: readonly DbRowObservation[]
  readonly inbound: readonly FrontierRow[]
}

const spelledOf = ({ value }: DbCellObservation): string =>
  value.kind === 'text' ? value.spelling : ''
const isDecimal = (v: string): boolean => v !== '' && [...v].every(ch => ch >= '0' && ch <= '9')
/** `v` is a flag as an engine renders one: `0` / `1`, or `true` / `false` whole or by first letter. */
const isFlag = (v: string): boolean => {
  const t = v.toLowerCase()
  return t === '0' || t === '1' || 'true'.startsWith(t) || 'false'.startsWith(t)
}

interface Restated {
  readonly values: readonly string[]
  readonly counts: readonly string[]
}

/**
 * The values of `row` that must name nothing of the actor's for it to be upkeep of `judged`, with the columns holding a
 * number of its own, or `null` when a cell already says something the judged row does not (module doc).
 */
function restatedValues(
  graph: DbSchemaGraph,
  judged: JudgedCells,
  row: DbRowObservation,
): Restated | null {
  const t = graph.tables.get(row.table)
  const home = graph.tables.get(judged.target.table)
  if (t === undefined || home === undefined) return null
  const open = new Set(undeclaredReferenceColumnsOf(t))
  const declared = new Set(t.foreignKeys.flatMap(f => f.columns.map(c => c.column)))
  const copied = new Set(
    [...home.columns].flatMap(([name, c]) =>
      joinsThrough(c.valueClass) ? [judged.cells.get(name) ?? ''] : [],
    ),
  )
  const key = joinFold(judged.target.pk)
  const values: string[] = []
  const counts: string[] = []
  const keyed: string[] = []
  for (const c of row.cells) {
    const v = spelledOf(c)
    if (v === '') continue
    if (declared.has(c.column)) return null
    // A MySQL `tinyint(1)` is no count to watch: one holding more than a flag holds the row (last arm).
    if (open.has(c.column) && joinsThrough(c.valueClass)) {
      // A small key may be any table's row, the actor's included: it is checked like every other number.
      if (!isDecimal(v) && joinFold(v) === key) continue
      if (!isDecimal(v) && !copied.has(v)) return null
      values.push(v)
      if (!isDecimal(v) || judged.cells.get(c.column) === v) continue
      if (v === judged.target.pk) keyed.push(c.column)
      else counts.push(c.column)
    } else if (t.primaryKey.includes(c.column)) {
      values.push(v)
    } else if (c.valueClass === 'boolean' && !isFlag(v)) {
      return null
    }
  }
  // The key standing twice: either cell may be a group numbered alike.
  return { values, counts: keyed.length > 1 ? [...counts, ...keyed] : counts }
}

/** Whether `now`, a later read of the row `opened` left out, still shows only upkeep (`undefined`: it is gone). */
export function upkeepStands(
  { row: opened, counts }: UpkeepRow,
  now: DbRowObservation | undefined,
): boolean {
  if (counts.length === 0) return true
  if (now === undefined) return false
  const before = new Map(opened.cells.map(c => [c.column, spelledOf(c)] as const))
  const after = new Map(now.cells.map(c => [c.column, spelledOf(c)] as const))
  if ([...before].every(([column, v]) => after.get(column) === v)) return true
  return counts.every(column => {
    const [from, to] = [before.get(column) ?? '', after.get(column) ?? '']
    return isDecimal(from) && isDecimal(to) && BigInt(to) > BigInt(from)
  })
}

/** Every row naming the actor (module doc), or `null` when some table could not be read for one. */
async function rowsNaming(
  plant: DbPlant,
  graph: DbSchemaGraph,
  actor: ActorRows,
  signal: AbortSignal,
): Promise<readonly DbRowObservation[] | null> {
  // A cell a UNIQUE key makes the identity row's own (a login name, an address) names it as its key does.
  const aliases = actor.identity.flatMap(r => {
    const unique = new Set(
      (graph.tables.get(r.table)?.uniqueKeys ?? []).flatMap(k => (k.length === 1 ? k : [])),
    )
    return r.cells
      .filter(c => unique.has(c.column) && joinsThrough(c.valueClass) && spelledOf(c) !== '')
      .map(spelledOf)
  })
  // Looked for as values of no one table: a table declaring an FK to the identity table for another reason (who added a
  // member) may still name the actor in a column declaring none, and `softLinkedRowsOf` skips it for a ref of that table.
  const spellings = [...actor.refs.map(r => r.pk), ...aliases].map(pk => ({ table: '', pk }))
  const omitted: DbOmittedTable[] = []
  const spelling = await softLinkedRowsOf(plant, graph, spellings, signal, omitted)
  if (omitted.length > 0) return null
  return [...actor.identity, ...[...actor.inbound, ...spelling].map(f => f.row)]
}

/** The rows among `soft` that are only upkeep of `judged`, by key (module doc). */
export async function upkeepRowsOf(
  plant: DbPlant,
  graph: DbSchemaGraph,
  judged: JudgedCells,
  actor: ActorRows,
  soft: readonly FrontierRow[],
  signal: AbortSignal,
): Promise<ReadonlyMap<string, UpkeepRow>> {
  if (actor.identity.length === 0 || compositePkComponents(judged.target.pk) !== null)
    return new Map()
  const candidates = soft.flatMap(({ key, row }) => {
    const restated = restatedValues(graph, judged, row)
    return restated === null ? [] : [{ key, row, ...restated }]
  })
  if (candidates.length === 0) return new Map()
  const naming = await rowsNaming(plant, graph, actor, signal)
  if (naming === null) return new Map()
  const judgedKey = rowKey(judged.target)
  const refers = (r: DbRowObservation, c: DbCellObservation): boolean => {
    const t = graph.tables.get(r.table)
    return t === undefined || mayReference(t, c.column, spelledOf(c))
  }
  const texts = naming
    .filter(r => rowKey(r) !== judgedKey)
    .flatMap(r => [r.pk, ...r.cells.filter(c => refers(r, c)).map(spelledOf)])
  const theirs = (v: string): boolean => texts.some(text => mayName(text, v))
  // A row spelling the actor is one of `naming` itself, whatever its values meet.
  const names = new Set(naming.map(rowKey))
  return new Map(
    candidates
      .filter(c => !names.has(c.key) && !c.values.some(theirs))
      .map(({ key, row, counts }) => [key, { row, counts }] as const),
  )
}
