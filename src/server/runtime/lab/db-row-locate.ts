/**
 * Track D3: the key-scoped row locates of the lab databases (`layer: runtime`), split out of `db-row-snapshot.ts`. None
 * reads a table whole to find a row, so a lab of any size and any number of databases answers:
 *   - `locateAddressedRowsAll`: every row a primary-key column of which holds any of a request's candidate keys, over
 *     every keyed table of every database (`<pk column> IN (...)`, every value hex-encoded by the dialect): a row whose
 *     whole key it is, and a composite-key row one component of which it is. One unreadable database refuses the whole
 *     locate (another row may sit there);
 *   - `locateOwnedRowKeys`: the rows of one table a persona's live anchors reach through declared FKs, the candidates its
 *     live custody walk (`lab-db-seed-adoption-fk-walk.ts`) can prove, however many (a composite-key row by its
 *     `compositeRowPk`). It proves nothing: the caller captures the ones it claims.
 *   - `scanGrantRowsOf`: every row of every table (keyed or not) of every database, for the caller to reduce host-side
 *     before anything is signed, beside the home database's link catalog; a keyless table the grant walk cannot hop
 *     through is named, never claimed covered.
 * Never throws (a typed refusal; an aborted read is `read_aborted`) and never branches on a table or column name.
 */
import type { DbOmittedTable, DbRowObservation } from '../../host-db-snapshot-log.ts'
import { joinFold, joinsThrough, linkIntegrityOf, projectLinkCatalog } from './db-catalog-facts.ts'
import { cellNamesOf } from './db-cell-names.ts'
import type { DbPlant, DbRowMatch, DbRowRef, DbSchemaGraph } from './db-plant.ts'
import {
  type DbKeyedForeignKey,
  singlePkOf,
  unreadableTablesOf,
  walkableFksOf,
} from './db-plant-reads.ts'
import {
  readTableRows,
  type AddressedRow,
  type AddressedRows,
  type CreatePlant,
  type DbLocateFailure,
  type DbSnapshotOwnershipContext,
  type GrantScan,
  type OwnedRowKeys,
} from './db-row-snapshot.ts'
import { readRowKey, tupleKey } from './lab-db-row-frontier.ts'
import {
  observeRow,
  resolveLiveRowOwnership,
  selectWhole,
  wholeRowColumns,
} from './lab-db-row-ownership.ts'
import { rowKey } from './lab-db-seed-adoption-fk-walk.ts'

const byText = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)

/** `body` with every thrown read error as the typed failure it is. */
async function readOr<T>(
  signal: AbortSignal,
  body: () => Promise<T>,
): Promise<T | DbLocateFailure> {
  try {
    return await body()
  } catch (err) {
    if (signal.aborted) return { kind: 'truncated', cause: 'read_aborted' }
    const why = err instanceof Error ? err.message : String(err)
    return { kind: 'refused', reason: `read_failed: ${why}` }
  }
}

/** One database's rows a primary-key column of which holds any of `pks`, each read whole. */
async function addressedIn(
  { plantIndex, plant, graph }: CreatePlant,
  pks: readonly [string, ...string[]],
  signal: AbortSignal,
): Promise<AddressedRows> {
  const unreadable = unreadableTablesOf(graph)
  if (unreadable !== null) return { kind: 'refused', reason: unreadable }
  const reqs = [...graph.tables]
    .sort(([a], [b]) => byText(a, b))
    .flatMap(([table, schema]): DbRowMatch[] => {
      const [first, ...rest] = schema.primaryKey
      if (first === undefined) return []
      const columns = wholeRowColumns(schema)
      return [{ table, match: 'exact', within: [first, ...rest], values: pks, columns }]
    })
  const outs = await plant.readSnapshot(signal, view => view.selectMatching(reqs, signal))
  if (outs.length !== reqs.length) return { kind: 'truncated', cause: 'count_mismatch' }
  const rows: AddressedRow[] = []
  for (const [i, { table, within, columns }] of reqs.entries()) {
    const out = outs[i]!
    if (out.kind === 'refused') return { kind: 'refused', reason: `${out.reason}:${table}` }
    const match = within.length === 1 ? 'primary_key' : 'key_component'
    const seen = new Set<string>()
    for (const values of out.rows) {
      const pk = readRowKey(graph, table, columns, values) ?? tupleKey(columns, values)
      // Two components of one row may each hold a key; a single key read twice is two rows, never folded.
      if (match === 'key_component' && seen.has(pk)) continue
      seen.add(pk)
      const custody = { kind: 'owner_identity_unresolved' } as const
      const row = observeRow(graph.tables.get(table)!, { table, pk }, columns, values, custody)
      rows.push({ plantIndex, match, row })
    }
  }
  return { kind: 'complete', rows }
}

/** Every row any of `pks` addresses across `plants` (module doc). */
export async function locateAddressedRowsAll(
  plants: readonly CreatePlant[],
  pks: readonly string[],
  signal: AbortSignal,
): Promise<AddressedRows> {
  const [first, ...rest] = new Set(pks)
  if (first === undefined) return { kind: 'complete', rows: [] }
  const reads = await Promise.all(
    plants.map(p => readOr(signal, () => addressedIn(p, [first, ...rest], signal))),
  )
  const rows: AddressedRow[] = []
  for (const read of reads) {
    // A database that did not answer may hold another row: its failure outranks every answer.
    if (read.kind !== 'complete') return read
    rows.push(...read.rows)
  }
  return { kind: 'complete', rows }
}

/**
 * Every row of every one of `plants`, host-side only (module doc). A table declaring no primary key may hold a grant
 * too, its rows keyed by their whole cell tuple (`readTableRows`). No cell carries such a key, so the grant walk
 * (`carriesToken`) reaches a keyless row only through a cell spelling a keyed row's key, and never walks on from it
 * through any other value: a keyless table one of whose rows shares such a value with another row, be it one entry of a
 * list, may join it unwalked (`unwalkableKeyless`), so it is named in `omittedTables` (`no_primary_key`) and its rows are
 * left out. A row of a database other than `home` carries that database's index in its table name, so two databases'
 * rows never share one key.
 */
export async function scanGrantRowsOf(
  plants: readonly CreatePlant[],
  home: number,
  signal: AbortSignal,
): Promise<GrantScan> {
  const homePlant = plants.find(p => p.plantIndex === home)
  if (homePlant === undefined) return { kind: 'refused', reason: 'lab_db_plant_unknown' }
  const scans = await Promise.all(
    plants.map(async p => ({
      at: p.plantIndex,
      graph: p.graph,
      read: await readTableRows(
        p.plant,
        p.graph,
        [...p.graph.tables.keys()],
        'deduplicate',
        signal,
      ),
    })),
  )
  const rows: DbRowObservation[] = []
  const homeRows: DbRowObservation[] = []
  const keyless = new Set<string>()
  for (const { at, graph, read } of scans) {
    if (read.kind !== 'complete') return read
    // One by one: a lab may have more rows than one call takes arguments.
    if (at === home) for (const r of read.rows) homeRows.push(r)
    const placed = (table: string): string =>
      at === home ? table : JSON.stringify(['lab_db', at, table])
    for (const [table, schema] of graph.tables)
      if (schema.primaryKey.length === 0) keyless.add(placed(table))
    for (const r of read.rows) rows.push({ ...r, table: placed(r.table) })
  }
  const integrity = await readOr(signal, () =>
    linkIntegrityOf(homePlant.plant, homePlant.graph, signal),
  )
  if (integrity.kind === 'refused' || integrity.kind === 'truncated') return integrity
  const omitted = unwalkableKeyless(rows, keyless)
  return {
    kind: 'complete',
    rows: rows.filter(r => !omitted.has(r.table)),
    links: [],
    omittedTables: [...omitted]
      .sort(byText)
      .map((table): DbOmittedTable => ({ table, reason: 'no_primary_key' })),
    fkEdges: [],
    linkCatalog: projectLinkCatalog(homePlant.graph, homeRows, integrity),
  }
}

// @syntactic-regex: wire-grammar Unicode general categories: everything that is no letter or digit of any script
const NO_LETTER_OR_DIGIT = /[^\p{L}\p{N}]+/gu
// @syntactic-regex: wire-grammar Unicode general categories: everything that is no pictograph
const NO_PICTOGRAPH = /[^\p{So}]+/gu

/**
 * `s` as another row may spell it: its letters and digits of every script, without case, accents or width, or its
 * pictographs when it has neither. `joinFold` keeps the letters that have a case alone, as the kernel's matcher does, so
 * a name in a script without one (Chinese, Arabic, Hebrew, Thai) is empty there. Only punctuation (`-`, `[]`) is here.
 */
function nameFold(s: string): string {
  const text = s.normalize('NFKD').toLowerCase()
  return text.replace(NO_LETTER_OR_DIGIT, '') || text.replace(NO_PICTOGRAPH, '')
}

/** The folded values (`nameFold`) a row may be joined by, its looser `words` apart (`CellNames`). */
interface RowNames {
  readonly names: ReadonlySet<string>
  readonly words: ReadonlySet<string>
}

/** What `r` says in its columns that can name an entity (`joinsThrough`), less every value `walked` rules out. */
function rowNamesOf(
  r: DbRowObservation,
  walked: (value: string, text: string) => boolean,
): RowNames {
  const names = new Set<string>()
  const words = new Set<string>()
  for (const { value, valueClass } of r.cells) {
    if (value.kind !== 'text' || !joinsThrough(valueClass)) continue
    const text = value.spelling
    const said = cellNamesOf(text)
    for (const v of said.names) if (!walked(v, text)) names.add(nameFold(v))
    for (const v of said.words) if (!walked(v, text)) words.add(nameFold(v))
  }
  names.delete('')
  words.delete('')
  return { names, words }
}

/**
 * The `keyless` tables a row of which says a value another row says too, whole or as one entry of a multi-valued cell
 * (`cellNamesOf`), unless it is spelled as the key of a keyed table's row: the walk reaches both rows through that row,
 * so that join is walked.
 */
function unwalkableKeyless(
  rows: readonly DbRowObservation[],
  keyless: ReadonlySet<string>,
): Set<string> {
  const out = new Set<string>()
  const keys = new Set(rows.filter(r => !keyless.has(r.table)).map(r => r.pk))
  // The walk reads the cell's own text: a key only its decoded JSON spells is not walked. Nor is a key the kernel's
  // matcher folds to nothing (`joinFold`): it names no row there.
  const walked = (v: string, text: string): boolean =>
    keys.has(v) && text.includes(v) && joinFold(v) !== ''
  const ofKeyless = rows
    .filter(r => keyless.has(r.table))
    .map(r => ({ table: r.table, said: rowNamesOf(r, walked) }))
  if (ofKeyless.length === 0) return out
  /** How many rows say each value a keyless row may be joined by. No other value is kept: a lab may hold very many. */
  const sayers = new Map<string, { asName: number; atAll: number }>()
  for (const { said } of ofKeyless)
    for (const values of [said.names, said.words])
      for (const v of values) sayers.set(v, { asName: 0, atAll: 0 })
  for (const r of rows) {
    const { names, words } = rowNamesOf(r, () => false)
    for (const v of names) {
      const count = sayers.get(v)
      if (count === undefined) continue
      count.asName++
      count.atAll++
    }
    for (const v of words) {
      const count = names.has(v) ? undefined : sayers.get(v)
      if (count !== undefined) count.atAll++
    }
  }
  for (const { table, said } of ofKeyless) {
    const joined =
      [...said.names].some(v => sayers.get(v)!.atAll > 1) ||
      // A word the row also has as a name was judged as one: the row itself is no second sayer.
      [...said.words].some(v => !said.names.has(v) && sayers.get(v)!.asName > 0)
    if (joined) out.add(table)
  }
  return out
}

/** One declared FK `from` of table `via`, walked from the row it references to the rows of `via` holding it. */
interface Descent {
  readonly via: string
  readonly from: DbKeyedForeignKey
  /** `via`'s other FKs whose parents the custody walk reaches through a `via` row, not only from it. */
  readonly across: readonly DbKeyedForeignKey[]
}

/**
 * The key columns that enter a `via` row as a row of its own: its single key, or a composite key when `via` is the
 * located `table` itself. Another composite-key row (or a keyless one) is only crossed to its parents: no FK the walk
 * follows references it.
 */
function entryKeyOf(graph: DbSchemaGraph, table: string, via: string): readonly string[] {
  const { primaryKey } = graph.tables.get(via)!
  return primaryKey.length === 1 || via === table ? primaryKey : []
}

/**
 * The FK descents that can lead to `table` (the custody walk's edges reversed): a referencing row is entered itself when
 * keyed (`entryKeyOf`), its other parents when it is a membership row (no single key, or a key that is itself an FK), and
 * a row of `table` it references is always a candidate. A descent leading nowhere near `table` is never read.
 */
function descentsTo(graph: DbSchemaGraph, table: string): Map<string, readonly Descent[]> {
  const all = [...graph.tables].flatMap(([via, t]) => {
    const pk = singlePkOf(graph, via)
    const fks = walkableFksOf(graph, t)
    const member = pk === null || fks.some(f => f.key.column === pk)
    return fks.map((from): Descent => {
      const across = fks.filter(f => f !== from && (member || f.refTable === table))
      return { via, from, across }
    })
  })
  const leads = new Set([table])
  const useful = (d: Descent): boolean =>
    (entryKeyOf(graph, table, d.via).length > 0 && leads.has(d.via)) ||
    d.across.some(f => leads.has(f.refTable))
  for (let size = 0; size !== leads.size;) {
    size = leads.size
    for (const d of all) if (useful(d)) leads.add(d.from.refTable)
  }
  const out = new Map<string, Descent[]>()
  for (const d of all.filter(useful))
    out.set(d.from.refTable, [...(out.get(d.from.refTable) ?? []), d])
  return out
}

/** The keys of the rows of `table` the persona `owner` (normalized handle) may live-own (module doc). */
export async function locateOwnedRowKeys(
  plant: DbPlant,
  graph: DbSchemaGraph,
  { table, owner }: { readonly table: string; readonly owner: string },
  ownership: DbSnapshotOwnershipContext,
  signal: AbortSignal,
): Promise<OwnedRowKeys> {
  const descents = descentsTo(graph, table)
  // A table the session may not read could hold the row that leads from an anchor to `table`.
  const hidden = [...descents.keys()].flatMap(t => graph.tables.get(t)!.unreadableReferrers)
  if (hidden.length > 0)
    return { kind: 'refused', reason: `unreadable_tables:${[...new Set(hidden)].sort().join(',')}` }
  const walk = async (view: DbPlant): Promise<OwnedRowKeys> => {
    const live = await resolveLiveRowOwnership(view, ownership.personas, signal, graph)
    const persona = live.personas.find(p => p.handle.trim().toLowerCase() === owner)
    const anchors = persona === undefined ? undefined : live.anchorsOf.get(persona.handle)
    // An owner the live plane cannot identify was never looked for: never the empty answer of one who owns no row.
    if (anchors === undefined) return { kind: 'refused', reason: 'owner_persona_unknown' }
    if (anchors.kind === 'refused') return { kind: 'refused', reason: anchors.refusal.reason }
    const seen = new Set(anchors.own)
    // `own` holds `rowKey`s: `[table, pk]`.
    let level = [...anchors.own].map((k): DbRowRef => {
      const [t, pk] = JSON.parse(k) as [string, string]
      return { table: t, pk }
    })
    const pks = new Set(level.filter(r => r.table === table).map(r => r.pk))
    while (level.length > 0) {
      const steps = level.flatMap(r => (descents.get(r.table) ?? []).map(d => ({ r, d })))
      const reqs = steps.map(({ r, d }) => {
        const entry = entryKeyOf(graph, table, d.via)
        const [first, ...rest] = [...new Set([...entry, ...d.across.map(f => f.key.column)])]
        // A useful descent enters the `via` row by its key or one of its other parents, so a column is always read.
        const columns = [first ?? d.from.key.column, ...rest] as const
        return { table: d.via, key: [[d.from.key.column, r.pk]] as const, columns }
      })
      const found = await selectWhole(view, reqs, signal)
      const next: DbRowRef[] = []
      for (const [i, { d }] of steps.entries())
        for (const values of found[i]!) {
          const { columns } = reqs[i]!
          const cell = (column: string) => values[columns.indexOf(column)] ?? null
          const entered = entryKeyOf(graph, table, d.via).length > 0
          const reached = [
            ...(entered ? [{ table: d.via, pk: readRowKey(graph, d.via, columns, values) }] : []),
            ...d.across.map(f => ({ table: f.refTable, pk: cell(f.key.column) })),
          ]
          for (const ref of reached) {
            if (ref.pk === null) continue
            const row = { table: ref.table, pk: ref.pk }
            if (seen.has(rowKey(row))) continue
            seen.add(rowKey(row))
            if (row.table === table) pks.add(row.pk)
            next.push(row)
          }
        }
      level = next
    }
    return { kind: 'complete', pks: [...pks].sort(byText) }
  }
  return readOr(signal, () => plant.readSnapshot(signal, walk))
}
