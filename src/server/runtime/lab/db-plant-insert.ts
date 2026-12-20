/**
 * Batched `DbPlant.insertOwned` (`layer: runtime`, `db-plant.ts` sibling). Every request keeps its own row-level
 * verdict; only the engine round trips are shared:
 *   1. graph-only refusals (column, composite FK, no owner reference) are decided per request without any read;
 *   2. the owners' FK closures and the tenant roots are read in batched levels (one exec per level, not per table);
 *   3. every admitted INSERT rides ONE fail-stop write exec (each statement its own row); the per-row truth is then read
 *      back from the DB itself: each fresh row is located by its own canary in ONE batched read, and only when the
 *      batch exec failed are the rows that did not land re-run alone, so a refused row never aborts a valid one;
 *   4. each inserted row's own closure (engine-filled columns included), its tenant root and its readback are verified
 *      in batched reads before the canary is recorded; a refused row stays unrecorded (never a planted canary).
 * Only the marker column carries the canary by design (format-preserving plant): a required non-key, non-UNIQUE text
 * column copies a same-tenant sibling's value verbatim (the canary only when no sibling exists), a required UNIQUE text
 * column takes the canary (a copy collides). A required non-key column the canary / instant cannot fill is copied
 * verbatim (an engine-typed sub-select) from a
 * same-tenant sibling row of the table, so a real app-valid value and polarity is preserved; without one only an
 * engine-typed fresh value fills (negative integer, uuid, `{}`) and a boolean / enum / unsigned / short-text column
 * refuses the table (wire seeding owns it; the plant never guesses a polarity). Every optional non-key, non-FK,
 * non-UNIQUE, non-integer / uuid column is copied from that sibling too (an app's ORM / response model may default a
 * nullable column it never reads back as NULL); without a sibling it stays engine-filled. A copied text cell that
 * carries an earlier plant's canary takes this row's canary instead. A text primary key takes the shape the table's
 * existing keys share (32-hex or hyphenated uuid, or a 20-char `xid`; with no row, the declared length 32 / 36 names it), else a
 * `kovo_pk_<16hex>`. An owner FK that is alone a UNIQUE key of a table already holding the owner's row refuses the
 * table as `unique_fk_1to1` (a 1:1 table never gets a second row).
 */
import { randomBytes, randomInt, randomUUID } from 'node:crypto'
import type { dialectOf } from './db-plant-dialects.ts'
import {
  type Closure,
  DbPlantProtocolError,
  existingRoots,
  type KeyBoundsRead,
  type ReadMany,
  rowKey,
  scopeVerdict,
  type SelectSpec,
  singlePkOf,
  walkClosures,
} from './db-plant-reads.ts'
import { keyLength, mintTextKey, type TextKeyShape, textKeyShapesOf } from './db-plant-text-key.ts'
import type {
  DbCellRef,
  DbColumnSchema,
  DbForeignKey,
  DbInsertRequest,
  DbPlantOutcome,
  DbPlantRefusal,
  DbPlantScope,
  DbSchemaGraph,
  DbValueClass,
} from './db-plant.ts'

type Dialect = ReturnType<typeof dialectOf>

const CANARY_PREFIX = 'kovo_tc_'

/**
 * A marker column's canary layout, both one 128-bit CSPRNG draw under the `kovo_tc_` seed prefix (so the kernel seed
 * grammar, the host marker grammar and the sibling-copy guard all still read it): `raw_token` is the 32-hex body
 * (40 chars), `bounded_text` the same 16 bytes as a 22-char base64url body (30 chars) for a bounded varchar too short
 * for the hex body. A column shorter than that holds no 128-bit prefixed canary and refuses (`column_too_short`).
 */
export type ColumnCanaryFormat = 'raw_token' | 'bounded_text'

const CANARY_LENGTH: Readonly<Record<ColumnCanaryFormat, number>> = {
  raw_token: CANARY_PREFIX.length + 32,
  bounded_text: CANARY_PREFIX.length + 22,
}

/** A fresh host-minted `kovo_tc_` canary in `format` (the prove-host seed grammar). */
export function mintFormattedCanary(format: ColumnCanaryFormat): string {
  switch (format) {
    case 'raw_token':
      return `${CANARY_PREFIX}${randomBytes(16).toString('hex')}`
    case 'bounded_text':
      return `${CANARY_PREFIX}${randomBytes(16).toString('base64url')}`
    default:
      return assertNever(format)
  }
}

/** The widest canary layout a text column's declared length holds, else null (too short for 128 bits). */
export function canaryFormatOf(column: DbColumnSchema): ColumnCanaryFormat | null {
  const fits = (format: ColumnCanaryFormat): boolean =>
    column.maxLength === null || column.maxLength >= CANARY_LENGTH[format]
  return fits('raw_token') ? 'raw_token' : fits('bounded_text') ? 'bounded_text' : null
}

/**
 * Magnitude of the smallest signed integer type a catalog reports as `signed_int` (2-byte `smallint`): a fresh negative
 * value below it fits every such column and never collides with a positive auto-increment sequence.
 */
const SMALLINT_MAGNITUDE = 2 ** 15
const negativeInt = (): string => `-${randomInt(1, SMALLINT_MAGNITUDE)}`

/** Why `name` of `tableName` cannot hold a canary (a text, non-key column of a single-PK table), else null. */
export function columnRefusal(
  graph: DbSchemaGraph,
  tableName: string,
  name: string,
): DbPlantRefusal | null {
  const table = graph.tables.get(tableName)
  if (!table) return 'table_unknown'
  const column = table.columns.get(name)
  if (!column) return 'column_unknown'
  if (singlePkOf(graph, tableName) === null) return 'no_single_primary_key'
  if (table.primaryKey.includes(name) || table.foreignKeys.some(f => f.column === name))
    return 'column_is_key'
  if (column.valueClass !== 'text') return 'column_not_text'
  return canaryFormatOf(column) === null ? 'column_too_short' : null
}

/**
 * How a fresh row fills one column it must name: a fixed SQL `value`, a same-tenant sibling `template` copy (else the
 * engine-typed `orphan` fill, null: refuse), or `unsatisfiable`.
 */
type ColumnFill =
  | { readonly kind: 'value'; readonly sql: string }
  | { readonly kind: 'template'; readonly orphan: string | null }
  | { readonly kind: 'unsatisfiable' }

const value = (sql: string): ColumnFill => ({ kind: 'value', sql })
const template = (orphan: string | null): ColumnFill => ({ kind: 'template', orphan })
const UNSATISFIABLE: ColumnFill = { kind: 'unsatisfiable' }

/**
 * A non-key column's role in the INSERT: the marker column, a UNIQUE one (a sibling copy collides), or any other.
 * Only the marker column holds the canary by design; every other text cell keeps the app's own format.
 */
type NonKeyRole = 'marker' | 'unique' | 'plain'

/**
 * A required non-FK column's fill: a key column takes a fresh engine-typed key (negative integer, uuid, short text key);
 * the marker column takes the canary; a non-marker text column copies a same-tenant sibling's value verbatim (the app's
 * own format: email, URI, key, timestamp text), the canary only when no sibling exists (no sample, no format to keep),
 * while a UNIQUE one (a copy collides) takes the fresh canary; a temporal column the insertion instant, and every other
 * one a sibling row's value (sibling-less: a fresh negative integer, uuid or `{}`, never a boolean / enum / unsigned /
 * text guess).
 */
function fillOf(
  d: Dialect,
  c: DbColumnSchema,
  key:
    | { readonly kind: 'key'; readonly textShape: TextKeyShape | null }
    | { readonly kind: 'non_key'; readonly role: NonKeyRole },
  plaintext: string,
): ColumnFill {
  const fits = (length: number): boolean => c.maxLength === null || c.maxLength >= length
  if (key.kind === 'key')
    switch (c.valueClass) {
      case 'signed_int':
        return value(negativeInt())
      case 'uuid':
        if (key.textShape === null) throw new Error('lab db plant: a uuid key was never shaped')
        return value(d.typed('UUID', mintTextKey(key.textShape)))
      case 'text':
        if (key.textShape === null) throw new Error('lab db plant: a text key was never shaped')
        return fits(keyLength(key.textShape))
          ? value(d.text(mintTextKey(key.textShape)))
          : UNSATISFIABLE
      default:
        return UNSATISFIABLE
    }
  switch (c.valueClass) {
    case 'text': {
      const canary = fits(plaintext.length) ? d.text(plaintext) : null
      switch (key.role) {
        case 'marker':
        case 'unique':
          return canary === null ? template(null) : value(canary)
        case 'plain':
          return template(canary)
        default:
          return assertNever(key.role)
      }
    }
    case 'temporal':
      return value('CURRENT_TIMESTAMP')
    case 'signed_int':
      return template(negativeInt())
    case 'uuid':
      return template(d.typed('UUID', randomUUID()))
    case 'json':
      return template(d.typed('JSON', '{}'))
    case 'unsigned_int':
    case 'boolean':
    case 'enum':
    case 'other':
      return template(null)
    default:
      return assertNever(c.valueClass)
  }
}

/** Integer / uuid columns: an engine default of these can silently reference an existing row. */
function holdsKey(c: DbValueClass): boolean {
  switch (c) {
    case 'signed_int':
    case 'unsigned_int':
    case 'uuid':
      return true
    case 'text':
    case 'temporal':
    case 'json':
    case 'boolean':
    case 'enum':
    case 'other':
      return false
    default:
      return assertNever(c)
  }
}

/** What the batched insert needs from the port: its dialect, batched reads, one write exec, and the ledger. */
export interface InsertOwnedHost {
  readonly d: Dialect
  readonly graph: DbSchemaGraph
  readonly read: ReadMany
  /** Batched smallest / largest text-form key reads (the fresh text primary key's shape). */
  readonly keyBounds: KeyBoundsRead
  /** Runs `statements` as ONE fail-stop engine exec (rejects when any statement fails). */
  readonly write: (statements: readonly string[], signal: AbortSignal) => Promise<void>
  /** Records the read-back canary in the port's planted-cell ledger. */
  readonly record: (cell: DbCellRef, plaintext: string, scope: DbPlantScope) => DbPlantOutcome
}

interface Planned {
  readonly i: number
  readonly req: DbInsertRequest
  readonly plaintext: string
  readonly statement: string
  /** The columns the INSERT names (every other one is engine-filled). */
  readonly named: ReadonlySet<string>
}

const refuse = (reason: DbPlantRefusal): DbPlantOutcome => ({ kind: 'refused', reason })

/**
 * Per request ONE `INSERT ... SELECT` of a fresh row under `req.owner`: every FK of the table to the owner's table
 * copies the owner row's referenced value (typed by the engine itself); every other FK whose parent table the owner's
 * own outbound FK closure reaches at exactly ONE row references that row; `req.column` (and a required UNIQUE text
 * column that fits) carries the canary; a required temporal column carries the engine's own `CURRENT_TIMESTAMP`; every
 * other required column follows `fillOf` (an unpinned FK or an unfillable column refuses the table); a rejected
 * statement (constraint, trigger) refuses it too. Outcomes align with `reqs`.
 */
export async function insertOwnedBatch(
  host: InsertOwnedHost,
  reqs: readonly DbInsertRequest[],
  signal: AbortSignal,
): Promise<DbPlantOutcome[]> {
  const { d, graph } = host
  const out = new Map<number, DbPlantOutcome>()
  const staged: { i: number; req: DbInsertRequest; ownerPk: string }[] = []
  for (const [i, req] of reqs.entries()) {
    const bad = columnRefusal(graph, req.table, req.column)
    if (bad !== null) out.set(i, refuse(bad))
    else if (graph.tables.get(req.table)!.compositeForeignKeys > 0)
      out.set(i, refuse('composite_foreign_key'))
    else {
      const ownerPk = singlePkOf(graph, req.owner.table)
      const ownerFk = graph.tables
        .get(req.table)!
        .foreignKeys.some(f => f.refTable === req.owner.table)
      if (ownerPk === null || !ownerFk) out.set(i, refuse('owner_reference_absent'))
      else staged.push({ i, req, ownerPk })
    }
  }
  // A 1:1 table (its owner FK alone a UNIQUE key) whose owner already holds a row never gets a second one.
  const held = await referencingRows(
    host,
    staged.map(s => ({ ...s, fks: uniqueOwnerFks(graph, s.req) })),
    signal,
  )
  for (const [at, s] of [...staged.entries()].reverse())
    if (held[at]!.length > 0) {
      out.set(s.i, refuse('unique_fk_1to1'))
      staged.splice(at, 1)
    }
  const keyShapes = await textKeyShapes(host, staged, signal)
  const owners = await walkClosures(
    graph,
    staged.filter(s => needsOwnerClosure(graph, s.req)).map(s => s.req.owner),
    host.read,
    signal,
  )
  const roots = await existingRoots(
    graph,
    staged.map(s => s.req.scope),
    host.read,
    signal,
  )
  const plans: { i: number; req: DbInsertRequest; ownerPk: string; plan: InsertPlan }[] = []
  for (const { i, req, ownerPk } of staged) {
    const plan = planOf(d, graph, req, owners, keyShapes)
    if (typeof plan === 'string') {
      out.set(i, refuse(plan))
      continue
    }
    const scoped = scopeVerdict(graph, req.scope, roots, owners, req.owner)
    if (scoped !== null) out.set(i, refuse(scoped))
    else plans.push({ i, req, ownerPk, plan })
  }
  const templated = plans.filter(p => p.plan.templated.size > 0)
  const siblings = await siblingRows(host, templated, roots, signal)
  const planned: Planned[] = []
  for (const { i, req, ownerPk, plan } of plans) {
    const at = templated.findIndex(t => t.i === i)
    const cells = cellsOf(d, graph, req, plan, at === -1 ? null : siblings[at]!)
    if (cells === null) {
      out.set(i, refuse('insert_unsatisfiable'))
      continue
    }
    const into = `${d.ident(req.table)} (${[...cells.keys()].map(d.ident).join(', ')})`
    const from = `${d.ident(req.owner.table)} WHERE ${d.equals(d.ident(ownerPk), req.owner.pk)}`
    const statement = `INSERT INTO ${into} SELECT ${[...cells.values()].join(', ')} FROM ${from}`
    planned.push({ i, req, plaintext: plan.plaintext, statement, named: new Set(cells.keys()) })
  }
  const located = await writeAndLocate(host, planned, out, signal)
  await verifyInserted(host, located, out, signal)
  return reqs.map((_, i) => {
    const outcome = out.get(i)
    if (outcome === undefined) throw new Error(`lab db plant: insert request ${i} has no outcome`)
    return outcome
  })
}

/** FKs of the table other than its references to the owner's table (each pinned through the owner's closure). */
const otherForeignKeys = (graph: DbSchemaGraph, req: DbInsertRequest) =>
  graph.tables.get(req.table)!.foreignKeys.filter(f => f.refTable !== req.owner.table)

/** The table's FKs to the owner's table that are alone a UNIQUE key of it (each owner holds at most one row). */
const uniqueOwnerFks = (graph: DbSchemaGraph, req: DbInsertRequest): DbForeignKey[] => {
  const table = graph.tables.get(req.table)!
  return table.foreignKeys.filter(
    f =>
      f.refTable === req.owner.table &&
      table.uniqueKeys.some(k => k.length === 1 && k[0] === f.column),
  )
}

/**
 * Per distinct table of `staged` whose single primary key is a required text / uuid column, the fresh key's shape
 * (`textKeyShapesOf`); every other table needs none.
 */
async function textKeyShapes(
  host: InsertOwnedHost,
  staged: readonly { readonly req: DbInsertRequest }[],
  signal: AbortSignal,
): Promise<Map<string, TextKeyShape>> {
  const columns = new Map<string, DbColumnSchema & { readonly name: string }>()
  for (const { req } of staged) {
    const pk = singlePkOf(host.graph, req.table)!
    const c = host.graph.tables.get(req.table)!.columns.get(pk)
    if (c !== undefined && c.required && (c.valueClass === 'text' || c.valueClass === 'uuid'))
      columns.set(req.table, { ...c, name: pk })
  }
  return textKeyShapesOf(host.graph, columns, host.keyBounds, signal)
}

/** The owner's closure is walked only when another FK needs pinning or the scope is cross-tenant. */
const needsOwnerClosure = (graph: DbSchemaGraph, req: DbInsertRequest): boolean =>
  otherForeignKeys(graph, req).length > 0 || req.scope.kind === 'cross_tenant'

/**
 * How a sibling-templated column fills without a sibling: a `required` one takes its engine-typed `orphan` fill (null:
 * the table refuses), an `optional` one stays engine-filled (omitted from the INSERT).
 */
type TemplateFill =
  | { readonly kind: 'required'; readonly orphan: string | null }
  | { readonly kind: 'optional' }

/** The INSERT's fixed column -> SQL value map, its sibling-templated columns and minted canary. */
interface InsertPlan {
  readonly cells: ReadonlyMap<string, string>
  /** Non-key columns a same-tenant sibling row fills, each with its sibling-less fill. */
  readonly templated: ReadonlyMap<string, TemplateFill>
  readonly plaintext: string
}

/** The INSERT's plan (with its minted canary), or why the table refuses. */
function planOf(
  d: Dialect,
  graph: DbSchemaGraph,
  req: DbInsertRequest,
  owners: ReadonlyMap<string, Closure>,
  keyShapes: ReadonlyMap<string, TextKeyShape>,
): InsertPlan | DbPlantRefusal {
  const table = graph.tables.get(req.table)!
  const format = canaryFormatOf(table.columns.get(req.column)!)
  if (format === null) return 'column_too_short'
  const plaintext = mintFormattedCanary(format)
  const fks = table.foreignKeys.filter(f => f.refTable === req.owner.table)
  const cells = new Map(fks.map(f => [f.column, d.ident(f.refColumn)]))
  const templated = new Map<string, TemplateFill>()
  const others = otherForeignKeys(graph, req)
  if (others.length > 0) {
    const ownerClosure = owners.get(rowKey(req.owner))
    if (ownerClosure === undefined) throw new Error('lab db plant: owner closure was never walked')
    if (ownerClosure.kind === 'refused') return ownerClosure.reason
    for (const fk of others) {
      const [parent, ...more] = ownerClosure.rows.filter(r => r.table === fk.refTable)
      const parentPk = singlePkOf(graph, fk.refTable)
      if (parent === undefined || more.length > 0 || parentPk === null) continue
      const where = `${d.ident(fk.refTable)} WHERE ${d.equals(d.ident(parentPk), parent.pk)}`
      cells.set(fk.column, `(SELECT ${d.ident(fk.refColumn)} FROM ${where})`)
    }
  }
  const unique = new Set(table.uniqueKeys.flat())
  for (const [name, c] of table.columns) {
    if (cells.has(name) || !(c.required || name === req.column)) continue
    if (table.foreignKeys.some(f => f.column === name)) return 'insert_unsatisfiable'
    const role: NonKeyRole = name === req.column ? 'marker' : unique.has(name) ? 'unique' : 'plain'
    const key = table.primaryKey.includes(name)
      ? ({ kind: 'key', textShape: keyShapes.get(req.table) ?? null } as const)
      : ({ kind: 'non_key', role } as const)
    const fill = fillOf(d, c, key, plaintext)
    switch (fill.kind) {
      case 'value':
        cells.set(name, fill.sql)
        break
      case 'template':
        templated.set(name, { kind: 'required', orphan: fill.orphan })
        break
      case 'unsatisfiable':
        return 'insert_unsatisfiable'
      default:
        return assertNever(fill)
    }
  }
  // Optional cells a sibling copies: never a key, FK, UNIQUE (a copy collides) or integer / uuid (a soft reference).
  for (const [name, c] of table.columns) {
    if (cells.has(name) || templated.has(name) || table.primaryKey.includes(name)) continue
    if (unique.has(name) || holdsKey(c.valueClass)) continue
    if (!table.foreignKeys.some(f => f.column === name)) templated.set(name, { kind: 'optional' })
  }
  return { cells, templated, plaintext }
}

/** The plan's full cell map: templated columns copy `sibling`'s value verbatim, else their orphan fill (null: refuse). */
function cellsOf(
  d: Dialect,
  graph: DbSchemaGraph,
  req: DbInsertRequest,
  plan: InsertPlan,
  sibling: string | null,
): Map<string, string> | null {
  const cells = new Map(plan.cells)
  const pk = d.ident(singlePkOf(graph, req.table)!)
  const columns = graph.tables.get(req.table)!.columns
  for (const [name, fill] of plan.templated) {
    if (sibling !== null) {
      const copied = siblingCopy(d, name, columns.get(name)!, plan.plaintext)
      cells.set(
        name,
        `(SELECT ${copied} FROM ${d.ident(req.table)} WHERE ${d.equals(pk, sibling)})`,
      )
    } else if (fill.kind === 'required') {
      if (fill.orphan === null) return null
      cells.set(name, fill.orphan)
    }
  }
  return cells
}

/**
 * The sibling's own cell, except a text cell holding an earlier plant's canary (`kovo_tc_`, `_` matching any char, so
 * the guard only over-matches): that copy takes this row's canary (a short column: NULL), so no canary ever lands in
 * two rows.
 */
function siblingCopy(d: Dialect, name: string, c: DbColumnSchema, plaintext: string): string {
  const cell = d.ident(name)
  if (c.valueClass !== 'text') return cell
  const fresh = c.maxLength === null || c.maxLength >= plaintext.length ? d.text(plaintext) : 'NULL'
  return `CASE WHEN ${d.asText(cell)} LIKE ${d.text(`%${CANARY_PREFIX}%`)} THEN ${fresh} ELSE ${cell} END`
}

const byText = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)

/**
 * Per want, the primary keys (sorted by text) of the existing rows of its table that reference the owner row through
 * one of `fks` (each an FK to the owner's table). Two batched read rounds: the owner rows' referenced values, then the
 * referencing rows.
 */
async function referencingRows(
  host: InsertOwnedHost,
  wants: readonly {
    readonly req: DbInsertRequest
    readonly ownerPk: string
    readonly fks: readonly DbForeignKey[]
  }[],
  signal: AbortSignal,
): Promise<string[][]> {
  const { graph } = host
  const asked = wants.flatMap((w, at) => (w.fks.length > 0 ? [{ ...w, at }] : []))
  const ownerCells = await host.read(
    asked.map(({ req, ownerPk, fks }) => ({
      table: req.owner.table,
      keyColumns: [ownerPk],
      keys: [req.owner.pk],
      columns: fks.map(f => f.refColumn),
      match: 'exact',
    })),
    signal,
  )
  const probes: { at: number; spec: SelectSpec }[] = []
  for (const [k, { at, req, fks }] of asked.entries()) {
    const owner = ownerCells[k]!
    if (owner.length !== 1) continue
    const columns = [singlePkOf(graph, req.table)!]
    for (const [j, fk] of fks.entries()) {
      const key = owner[0]![j]
      if (key === null || key === undefined) continue
      probes.push({
        at,
        spec: { table: req.table, keyColumns: [fk.column], keys: [key], columns, match: 'exact' },
      })
    }
  }
  const found = await host.read(
    probes.map(p => p.spec),
    signal,
  )
  const keys = wants.map(() => new Set<string>())
  for (const [k, { at, spec }] of probes.entries())
    for (const [key] of found[k]!) {
      if (key === null || key === undefined)
        throw new DbPlantProtocolError(
          `referencing ${spec.table}: a matched row has a NULL primary key`,
        )
      keys[at]!.add(key)
    }
  return keys.map(c => [...c].sort(byText))
}

/**
 * Per want, the first (by primary-key text) existing row of its table that references the owner row through an owner
 * FK and, for a cross-tenant scope, whose own walked closure sits under exactly the scope's tenant root; null when
 * none does. Three batched read rounds: the owner rows' referenced values, the candidate rows, their closures.
 */
async function siblingRows(
  host: InsertOwnedHost,
  wants: readonly { readonly req: DbInsertRequest; readonly ownerPk: string }[],
  roots: ReadonlySet<string>,
  signal: AbortSignal,
): Promise<(string | null)[]> {
  const { graph } = host
  const ordered = await referencingRows(
    host,
    wants.map(w => ({
      ...w,
      fks: graph.tables.get(w.req.table)!.foreignKeys.filter(f => f.refTable === w.req.owner.table),
    })),
    signal,
  )
  const starts = wants.flatMap(({ req }, at) =>
    req.scope.kind === 'cross_tenant' ? ordered[at]!.map(pk => ({ table: req.table, pk })) : [],
  )
  const closures = await walkClosures(graph, starts, host.read, signal)
  return wants.map(({ req }, at) => {
    const ok = (pk: string) =>
      scopeVerdict(graph, req.scope, roots, closures, { table: req.table, pk }) === null
    return ordered[at]!.find(ok) ?? null
  })
}

/** Rows of `planned` located by their canary (exactly one key each); every other request gets its refusal. */
async function writeAndLocate(
  host: InsertOwnedHost,
  planned: readonly Planned[],
  out: Map<number, DbPlantOutcome>,
  signal: AbortSignal,
): Promise<{ p: Planned; cell: DbCellRef }[]> {
  if (planned.length === 0) return []
  const batchFailed = !(await tryWrite(host, planned, signal))
  const keys = await locate(host, planned, signal)
  const settled = planned.map((p, at) => ({ p, keys: keys[at]! }))
  if (batchFailed) {
    // The fail-stop batch stopped at (or rolled back around) a rejected statement: re-run each row that did not land
    // alone, so only a statement the engine itself rejects is refused.
    const retry: Planned[] = []
    for (const s of settled.filter(s => s.keys.length === 0)) {
      if (await tryWrite(host, [s.p], signal)) retry.push(s.p)
      else out.set(s.p.i, refuse('insert_rejected'))
    }
    const again = await locate(host, retry, signal)
    for (const [at, p] of retry.entries()) settled.find(s => s.p === p)!.keys = again[at]!
  }
  const located: { p: Planned; cell: DbCellRef }[] = []
  for (const { p, keys: found } of settled) {
    if (out.has(p.i)) continue
    if (found.length !== 1) out.set(p.i, refuse('owner_reference_absent'))
    else located.push({ p, cell: { table: p.req.table, pk: found[0]!, column: p.req.column } })
  }
  return located
}

async function tryWrite(
  host: InsertOwnedHost,
  planned: readonly Planned[],
  signal: AbortSignal,
): Promise<boolean> {
  try {
    await host.write(
      planned.map(p => p.statement),
      signal,
    )
    return true
  } catch (err) {
    signal.throwIfAborted()
    if (err instanceof DbPlantProtocolError) throw err
    return false
  }
}

/** Distinct primary keys of the rows carrying each request's canary in its column (ONE batched read). */
async function locate(
  host: InsertOwnedHost,
  planned: readonly Planned[],
  signal: AbortSignal,
): Promise<string[][]> {
  const specs = planned.map(p => {
    const pk = singlePkOf(host.graph, p.req.table)!
    const spec = { table: p.req.table, keyColumns: [p.req.column], keys: [p.plaintext] } as const
    return { ...spec, columns: [pk], match: 'exact' } as const
  })
  const rows = await host.read(specs, signal)
  return rows.map((found, at) => {
    const keys = new Set<string>()
    for (const [key] of found) {
      if (key === null || key === undefined)
        throw new DbPlantProtocolError(
          `lookup ${specs[at]!.table}: a matched row has a NULL primary key`,
        )
      keys.add(key)
    }
    return [...keys]
  })
}

/**
 * The engine fills every column the INSERT omits (DEFAULT, trigger), so the owner's closure proves nothing about the
 * new row's: a row whose omitted integer / uuid column landed on an existing primary key is deleted and refused, then
 * each kept row's own closure is walked, its tenant root re-read and its cell read back by primary key; only an exact
 * canary readback under the scope is recorded.
 */
async function verifyInserted(
  host: InsertOwnedHost,
  all: readonly { p: Planned; cell: DbCellRef }[],
  out: Map<number, DbPlantOutcome>,
  signal: AbortSignal,
): Promise<void> {
  if (all.length === 0) return
  const { graph } = host
  const attached = await defaultAttachedKeys(host, all, signal)
  const dropped = all.filter((_, at) => attached[at])
  if (dropped.length > 0) {
    // Roll the fresh rows back: an engine default that names an existing row would attach the canary to it.
    await host.write(
      dropped.map(({ cell }) => {
        const pk = host.d.ident(singlePkOf(graph, cell.table)!)
        return `DELETE FROM ${host.d.ident(cell.table)} WHERE ${host.d.equals(pk, cell.pk)}`
      }),
      signal,
    )
    for (const { p } of dropped) out.set(p.i, refuse('default_attached_key'))
  }
  const located = all.filter((_, at) => !attached[at])
  if (located.length === 0) return
  const closures = await walkClosures(
    graph,
    located.filter(l => l.p.req.scope.kind === 'cross_tenant').map(l => l.cell),
    host.read,
    signal,
  )
  const roots = await existingRoots(
    graph,
    located.map(l => l.p.req.scope),
    host.read,
    signal,
  )
  const readbacks = await host.read(
    located.map(({ cell }) => ({
      table: cell.table,
      keyColumns: [singlePkOf(graph, cell.table)!],
      keys: [cell.pk],
      columns: [cell.column],
      match: 'exact',
    })),
    signal,
  )
  for (const [at, { p, cell }] of located.entries()) {
    const scoped = scopeVerdict(graph, p.req.scope, roots, closures, cell)
    if (scoped !== null) {
      out.set(p.i, refuse(scoped))
      continue
    }
    const back = readbacks[at]!
    out.set(
      p.i,
      back.length === 1 && back[0]![0] === p.plaintext
        ? host.record(cell, p.plaintext, p.req.scope)
        : refuse('readback_mismatch'),
    )
  }
}

/**
 * Per inserted row, whether any integer / uuid column the INSERT omitted (other than its own primary key) carries the
 * primary-key value of an existing row of ANY single-key table of the graph (the row itself excepted): an engine
 * `DEFAULT 1` would silently attach the fresh row to a shared parent, declared FK or not. Two batched reads.
 */
async function defaultAttachedKeys(
  host: InsertOwnedHost,
  located: readonly { p: Planned; cell: DbCellRef }[],
  signal: AbortSignal,
): Promise<boolean[]> {
  const { graph } = host
  const probed: { at: number; spec: SelectSpec }[] = []
  for (const [at, { p, cell }] of located.entries()) {
    const pk = singlePkOf(graph, cell.table)!
    const columns = [...graph.tables.get(cell.table)!.columns]
      .filter(([name, c]) => name !== pk && !p.named.has(name) && holdsKey(c.valueClass))
      .map(([name]) => name)
    if (columns.length > 0)
      probed.push({
        at,
        spec: { table: cell.table, keyColumns: [pk], keys: [cell.pk], columns, match: 'exact' },
      })
  }
  const backs = await host.read(
    probed.map(p => p.spec),
    signal,
  )
  const keyed = [...graph.tables.keys()].flatMap(table => {
    const pk = singlePkOf(graph, table)
    return pk === null ? [] : [{ table, pk }]
  })
  const hits: { at: number; spec: SelectSpec }[] = []
  for (const [k, { at }] of probed.entries()) {
    const back = backs[k]!
    if (back.length !== 1) continue
    for (const key of new Set(back[0]!))
      if (key !== null)
        for (const { table, pk } of keyed)
          hits.push({
            at,
            spec: { table, keyColumns: [pk], keys: [key], columns: [pk], match: 'exact' },
          })
  }
  const found = await host.read(
    hits.map(h => h.spec),
    signal,
  )
  const attached = located.map(() => false)
  for (const [k, { at, spec }] of hits.entries()) {
    const own = located[at]!.cell
    if (found[k]!.some(([key]) => !(spec.table === own.table && key === own.pk)))
      attached[at] = true
  }
  return attached
}

function assertNever(value: never): never {
  throw new Error(`Unhandled DbPlant fill variant ${JSON.stringify(value)}`)
}
