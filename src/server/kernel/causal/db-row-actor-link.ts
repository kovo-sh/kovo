/**
 * The ONE judge of whether a database row is linked to the actor before the probe ran (`layer: kernel`; pure, sync,
 * zero-I/O, zero-LLM, zero table / column vocabulary). A link means the actor may be entitled to the row, so every doubt
 * links (fail closed). What a cell can refer to is read from the host's signed link catalog alone (`CellReference`):
 *  - `none`: a flag, an instant, or a fractional / floating-point number names no row. A flag column that is part of a
 *    key, that the host could not attest as a flag (`tinyint(1)`), or that holds anything but a flag's spelling is `open`;
 *  - `declared`: a foreign-key column speaks only for the key it references. Columns joined by foreign keys share one key
 *    domain, so a 1:1 table keyed by its foreign key speaks for its parent, and a shared container is always reached;
 *  - `engine_generated_pk`: a table's own single-column key the engine draws. Two tables' counters meet by coincidence,
 *    so such a key never refers to another table's drawn key; every foreign key and `open` cell still refers to it. The
 *    catalog says the engine can draw a key, never that it did: a row standing under the judged row's own key may be its
 *    1:1 extension the app keyed by it (`extensionEdge`, `frontierRowSharesKey`, the read stage's `sharedKeyGrantsActor`);
 *  - `open`: anything else (an enum, a scale-0 number, a column with no declared key, a key the app itself assigns, a
 *    composite key's component). It may refer to any row whose key it spells.
 * Two cells meet when neither is `none` and either one is `open` or both speak for one key domain; a high-entropy id met
 * twice is never a coincidence, whatever its columns declare. With no signed catalog (a recorded capsule), or one whose
 * SQLite foreign-key check failed, every cell is `open`.
 *
 * `evaluateActorLink` walks the grant frontier from the judged row over every such meeting (a row naming a reached row's
 * key, or named by a reached row) and over every bracket row a reached row refers to (`refersToKey`). It links when the
 * judged row, a reached row, or a bracket row naming a reached key:
 *  - is held by the actor, or names it (`identifies`, or a mailbox domain the owner does not share);
 *  - names the key of a frontier row the actor holds, or refers to a bracket row it holds;
 *  - shares any whole cell with a frontier row the actor holds (a group both an owner's grant and the actor's membership
 *    carry, with no row keyed by it).
 */
import { compositePkComponents, compositeRowPk } from '../../core/ids/custody-ids.ts'
import type {
  DbCellObservation,
  DbLinkCatalogFact,
  DbLinkCatalogFk,
  DbLinkCatalogTable,
  DbRowValueClass,
} from '../../host-db-snapshot-log.ts'
import { isValidBaselineObjectId } from '../support/value-provenance.ts'
import { extractMailboxes } from '../support/wire-identity-floor.ts'
import {
  carriesObjectId,
  carriesToken,
  foldedId,
  holds,
  identifies,
  isDecimalLiteral,
  norm,
  type Owner,
  type PartyIdentities,
  type PartyMatchScope,
} from './db-row-diff-parties.ts'
import type {
  ActorLinkCell,
  ActorLinkVerdict,
  ActorLinkWitness,
  CellReference,
} from './db-row-diff-types.ts'
import type { FrameRead, FrameRow } from './frame-stable.ts'

/** One indexed read: the bracket rows beside the grant frontier (`links`). */
export interface LinkRead extends FrameRead {
  readonly rows: ReadonlyMap<string, FrameRow>
}
export interface LinkParties {
  readonly actor: Owner
  readonly owner: Owner
  readonly actorIds: PartyIdentities
  readonly ownerIds: PartyIdentities
}

// ---- what a cell can refer to ----

const columnKey = (table: string, column: string): string => JSON.stringify([table, column])

/**
 * How far the read's catalog types a cell: `absent` (a recorded capsule without one: every cell `open`, a composite key
 * matched as one spelling, as it was judged when recorded), `unsound` (SQLite holds rows its own foreign keys do not
 * cover: every cell `open`), or `attested`.
 */
type LinkSchema =
  | { readonly kind: 'absent' }
  | { readonly kind: 'unsound' }
  | {
      readonly kind: 'attested'
      readonly tables: ReadonlyMap<string, DbLinkCatalogTable>
      /** Every column of a declared key, and every column a foreign key references. */
      readonly keyed: ReadonlySet<string>
      readonly domainOf: (table: string, column: string) => string
    }

const paired = (fk: DbLinkCatalogFk): boolean => fk.columns.length === fk.refColumns.length

function linkSchemaOf(catalog: DbLinkCatalogFact | undefined): LinkSchema {
  if (catalog === undefined) return { kind: 'absent' }
  if (catalog.sqliteFkCheckPassed === false) return { kind: 'unsound' }
  const parents = new Map<string, string>()
  const rootOf = (key: string): string => {
    let root = key
    for (let up = parents.get(root); up !== undefined; up = parents.get(root)) root = up
    return root
  }
  const keyed = new Set<string>()
  for (const t of catalog.tables) {
    for (const column of t.primaryKey) keyed.add(columnKey(t.table, column))
    for (const fk of t.foreignKeys) {
      for (const column of fk.columns) keyed.add(columnKey(t.table, column))
      for (const column of fk.refColumns) keyed.add(columnKey(fk.refTable, column))
      if (!paired(fk)) continue
      fk.columns.forEach((column, i) => {
        const child = rootOf(columnKey(t.table, column))
        const parent = rootOf(columnKey(fk.refTable, fk.refColumns[i]!))
        if (child !== parent) parents.set(child, parent)
      })
    }
  }
  return {
    kind: 'attested',
    tables: new Map(catalog.tables.map(t => [t.table, t] as const)),
    keyed,
    domainOf: (table, column) => rootOf(columnKey(table, column)),
  }
}

/** `v` is a flag as an engine renders one: `0` / `1`, or `true` / `false` whole or by first letter. */
function isFlagSpelling(v: string): boolean {
  const t = v.toLowerCase()
  return t === '0' || t === '1' || (t !== '' && ('true'.startsWith(t) || 'false'.startsWith(t)))
}
const OPEN: CellReference = { kind: 'open' }
const NONE: CellReference = { kind: 'none' }

/** What a cell of `table.column` can refer to (module doc). */
function referenceOf(
  schema: LinkSchema,
  table: string,
  { column, valueClass, value }: DbCellObservation,
): CellReference {
  if (schema.kind !== 'attested') return OPEN
  if (valueClass === 'temporal') return NONE
  const t = schema.tables.get(table)
  if (t === undefined) return OPEN
  if (!schema.keyed.has(columnKey(table, column))) {
    if (t.fractionalOrFloatColumns.includes(column)) return NONE
    const flag =
      valueClass === 'boolean' &&
      t.nonBoolTinyint1Columns?.includes(column) !== true &&
      (value.kind === 'null' || isFlagSpelling(value.spelling))
    return flag ? NONE : OPEN
  }
  const fks = t.foreignKeys.filter(fk => fk.columns.includes(column))
  // A foreign key whose parent columns the host could not pair says nothing about which key it names.
  if (fks.length > 0)
    return fks.every(paired)
      ? { kind: 'declared', keyDomain: schema.domainOf(table, column) }
      : OPEN
  const ownKey = t.primaryKey.length === 1 && t.primaryKey[0] === column
  return ownKey && t.pkEngineFilled ? { kind: 'engine_generated_pk', table } : OPEN
}

/** One non-null cell of a read row, as the walk compares it. */
interface LinkCell extends ActorLinkCell {
  readonly folded: string
  readonly ref: CellReference
  /** The key domain a `declared` or `engine_generated_pk` cell speaks for. */
  readonly domain: string
  readonly isKey: boolean
  /** The cell can name an entity a grant joins through (`joinsThrough`). */
  readonly joins: boolean
}

/** Whether a cell of this class can join two rows when no catalog types it. An unknown class joins (fail closed). */
function joinsThrough(c: DbRowValueClass): boolean {
  switch (c) {
    case 'boolean':
    case 'temporal':
      return false
    case 'text':
    case 'signed_int':
    case 'unsigned_int':
    case 'uuid':
    case 'json':
    case 'enum':
    case 'other':
      return true
    default: {
      const unreachable: never = c
      void unreachable
      return true
    }
  }
}

function linkCellOf(
  schema: LinkSchema,
  table: string,
  cell: DbCellObservation,
  isKey: boolean,
): LinkCell | null {
  if (cell.value.kind !== 'text') return null
  const { column } = cell
  const value = cell.value.spelling
  const ref = referenceOf(schema, table, cell)
  if (ref.kind === 'none') return null
  return {
    table,
    column,
    value,
    folded: foldedId(value),
    ref,
    domain: schema.kind === 'attested' ? schema.domainOf(table, column) : '',
    isKey,
    // A column of a table the catalog types is no flag or instant here: those are `none`.
    joins:
      (schema.kind === 'attested' && schema.tables.has(table)) || joinsThrough(cell.valueClass),
  }
}

/** `a` and `b` can refer to one row, whatever they spell (module doc). */
function speakTogether(a: LinkCell, b: LinkCell): boolean {
  if (a.ref.kind === 'open' || b.ref.kind === 'open' || a.domain === b.domain) return true
  return a.folded === b.folded && isValidBaselineObjectId(a.value)
}
/** `a` and `b` can refer to one row and spell the same whole value. */
const sameEntity = (a: LinkCell, b: LinkCell): boolean =>
  a.folded !== '' && a.folded === b.folded && speakTogether(a, b)

/**
 * Whether `text` names a row key spelled `key`, whatever its column declares (the catalog only ever narrows it). An object
 * id is named in any spelling, joined to another id with no delimiter included (`carriesObjectId`: fail closed). Both
 * components of a two-level path (`4.7`) are keys, so a decimal spelling is split here: a column the catalog declares
 * fractional is never asked.
 */
export const mayNameKey = (text: string, key: string): boolean =>
  carriesToken(text, key) ||
  carriesObjectId(text, key) ||
  (isDecimalLiteral(text) && text.split('.').some(v => carriesToken(v, key)))
const names = (cell: LinkCell, key: LinkCell): boolean =>
  cell.folded.includes(key.folded) && speakTogether(cell, key) && mayNameKey(cell.value, key.value)

/** The whole entries of `text` when it spells one list (a JSON array, a PostgreSQL array literal), else none. */
function listEntries(text: string): readonly string[] {
  const t = text.trim()
  const isList = (t.startsWith('[') && t.endsWith(']')) || (t.startsWith('{') && t.endsWith('}'))
  if (!isList) return []
  return t
    .slice(1, -1)
    .split(',')
    .map(e => e.trim())
    .map(e => (e.length > 1 && e.startsWith('"') && e.endsWith('"') ? e.slice(1, -1) : e))
}
/**
 * Whether `text` refers to the bracket row keyed `key`: an object id in any spelling (`mayNameKey`), a short key only as
 * the whole cell or one whole list entry. A bracket row met by a number inside a sentence, a date or a JSON setting
 * (`Call at 9` beside the actor's own row 9) is a coincidence, and would hide a real cross-tenant proof.
 */
export const refersToKey = (text: string, key: string): boolean =>
  isValidBaselineObjectId(key)
    ? mayNameKey(text, key)
    : foldedId(key) !== '' &&
      (foldedId(text) === foldedId(key) || listEntries(text).some(e => norm(e) === norm(key)))
const refersTo = (cell: LinkCell, key: LinkCell): boolean =>
  speakTogether(cell, key) && refersToKey(cell.value, key.value)

/** A read row's cells that can refer to a row, beside the cells another row names it by. */
interface LinkNode {
  readonly row: FrameRow
  readonly cells: readonly LinkCell[]
  readonly keys: readonly LinkCell[]
}

function linkNodeOf(schema: LinkSchema, row: FrameRow): LinkNode {
  const { table, pk } = row.row
  const components = schema.kind === 'absent' ? null : compositePkComponents(pk)
  const declared = schema.kind === 'attested' ? schema.tables.get(table)?.primaryKey : undefined
  const spelled = row.row.cells.filter(c => c.value.kind === 'text' && c.value.spelling === pk)
  const single = declared?.length === 1 ? declared[0]! : (spelled[0]?.column ?? 'primary key')
  const keyCells = (components ?? [[single, pk] as const]).flatMap(([column, spelling]) => {
    const read = row.cells.get(column)?.valueClass ?? 'other'
    const cell = { column, valueClass: read, value: { kind: 'text', spelling } } as const
    return linkCellOf(schema, table, cell, true) ?? []
  })
  const keyColumns = new Set(keyCells.map(k => k.column))
  return {
    row,
    cells: row.row.cells.flatMap(c => linkCellOf(schema, table, c, keyColumns.has(c.column)) ?? []),
    // A composite key's component that is itself a foreign key names its parent's row, never this one.
    keys: components === null ? keyCells : keyCells.filter(k => k.ref.kind !== 'declared'),
  }
}

// ---- the edges between two rows ----

/** One meeting of two rows: the cell on the judged side of the walk, then the cell it met. */
interface LinkEdge {
  readonly kind: ActorLinkWitness['kind']
  readonly near: ActorLinkCell
  readonly far: ActorLinkCell
}

function kindOf(a: LinkCell, b: LinkCell): ActorLinkWitness['kind'] {
  if (a.ref.kind === 'declared' || b.ref.kind === 'declared') return 'declared_fk'
  return a.isKey && b.isKey ? 'same_pk' : 'shared_value'
}
const edgeOf = (near: LinkCell, far: LinkCell): LinkEdge => ({
  kind: kindOf(near, far),
  near,
  far,
})

/** A foreign key `child` declares into `parent`'s table that its whole tuple satisfies: the child's end, the parent's. */
function declaredEdge(
  schema: LinkSchema,
  child: LinkNode,
  parent: LinkNode,
): { readonly child: ActorLinkCell; readonly parent: ActorLinkCell; composite: boolean } | null {
  if (schema.kind !== 'attested') return null
  const { table } = child.row.row
  const spelling = (n: LinkNode, column: string): string | null => {
    const v = n.row.cells.get(column)?.value
    return v?.kind === 'text' ? v.spelling : null
  }
  for (const fk of schema.tables.get(table)?.foreignKeys ?? []) {
    if (fk.refTable !== parent.row.row.table || !paired(fk) || fk.columns.length === 0) continue
    const pairs = fk.columns.map(
      (c, i) => [spelling(child, c), spelling(parent, fk.refColumns[i]!)] as const,
    )
    if (!pairs.every(([a, b]) => a !== null && b !== null && foldedId(a) === foldedId(b))) continue
    const composite = fk.columns.length > 1
    const end = (n: LinkNode, columns: readonly string[]): ActorLinkCell => {
      const values = columns.map(c => [c, spelling(n, c)!] as const)
      return {
        table: n.row.row.table,
        column: columns[0]!,
        value: composite ? compositeRowPk(values) : values[0]![1],
      }
    }
    return { child: end(child, fk.columns), parent: end(parent, fk.refColumns), composite }
  }
  return null
}

/** `from` names the row `to`: by a cell that `meets` its key, or by a declared foreign key into it. */
function namingEdge(
  schema: LinkSchema,
  from: LinkNode,
  to: LinkNode,
  meets: (cell: LinkCell, key: LinkCell) => boolean = names,
): { readonly namer: ActorLinkCell; readonly named: ActorLinkCell; kind: LinkEdge['kind'] } | null {
  for (const key of to.keys)
    for (const cell of from.cells)
      if (meets(cell, key)) return { namer: cell, named: key, kind: kindOf(cell, key) }
  const fk = declaredEdge(schema, from, to)
  if (fk === null) return null
  return { namer: fk.child, named: fk.parent, kind: fk.composite ? 'composite_fk' : 'declared_fk' }
}

/** The walk steps from the reached row `near` to `far`: `far` names it, or it names `far`. */
function stepEdge(schema: LinkSchema, near: LinkNode, far: LinkNode): LinkEdge | null {
  const inbound = namingEdge(schema, far, near)
  if (inbound !== null) return { kind: inbound.kind, near: inbound.named, far: inbound.namer }
  const outbound = namingEdge(schema, near, far)
  return outbound && { kind: outbound.kind, near: outbound.namer, far: outbound.named }
}

/**
 * `far`, a row of another table, stands under the very key of `near` and both keys are ones an engine can draw: `far` may
 * be a 1:1 extension of `near` the app keyed by it. A key that is itself a foreign key names its own parent alone.
 */
function extensionEdge(near: LinkNode, far: LinkNode): LinkEdge | null {
  const drawn = (n: LinkNode): LinkCell | undefined =>
    n.keys.find(k => k.ref.kind === 'engine_generated_pk')
  const [a, b] = [drawn(near), drawn(far)]
  if (a === undefined || b === undefined || a.table === b.table) return null
  return a.folded === b.folded ? { kind: 'same_pk', near: a, far: b } : null
}

// ---- the actor's side ----

const domainsOf = (values: Iterable<string>): Set<string> =>
  new Set([...values].flatMap(extractMailboxes).map(m => norm(m.slice(m.lastIndexOf('@') + 1))))

const nodesOf = (schema: LinkSchema, rows: Iterable<FrameRow>): LinkNode[] =>
  [...rows].map(r => linkNodeOf(schema, r))
const heldBy = (rows: Iterable<FrameRow>, who: Owner, scope: PartyMatchScope): FrameRow[] =>
  [...rows].filter(r => holds(r.row, who, scope))

/**
 * Whether a database cell read beside `s0` names the party `who`: it identifies the party (`identifies`), or refers to
 * the key of a row the party holds. A bracket row's key counts always, its identity row in the frontier once a catalog
 * types the cells (`owner_id = 1` names the user 1, a flag or a price of `1` names nobody).
 */
export function partyCellJudge(
  s0: LinkRead,
  who: Owner,
  ids: PartyIdentities,
  scope: PartyMatchScope = 'principal_or_tenant',
): (table: string, cell: DbCellObservation) => boolean {
  const schema = linkSchemaOf(s0.fact.linkCatalog)
  const rows = [
    ...heldBy(s0.rows.values(), who, scope),
    ...(schema.kind === 'absent' ? [] : heldBy(s0.links.values(), who, scope)),
  ]
  const keys = nodesOf(schema, rows).flatMap(n => n.keys)
  return (table, cell) => {
    const c = linkCellOf(schema, table, cell, false)
    return c !== null && (identifies(ids, c.value) || keys.some(k => sameEntity(c, k)))
  }
}

/** How a walked row names the actor: the cell met, and the actor's own cell when it is another one. */
type ActorHit = {
  readonly kind: ActorLinkWitness['kind']
  readonly cells: readonly ActorLinkCell[]
}

function actorHitJudge(
  schema: LinkSchema,
  s0: LinkRead,
  who: LinkParties,
  scope: PartyMatchScope,
): (n: LinkNode) => ActorHit | null {
  const textOf = (r: FrameRow): string[] =>
    r.row.cells.flatMap(({ value: v }) => (v.kind === 'text' ? [v.spelling] : []))
  const actorRows = heldBy(s0.links.values(), who.actor, scope)
  const ownerText = heldBy(s0.links.values(), who.owner, scope).flatMap(textOf)
  const ownerMail = [...(who.ownerIds.mailboxes ?? []), ...who.ownerIds.ownMailboxes]
  const ownerDomains = domainsOf([...ownerMail, ...ownerText])
  const actorDomains = domainsOf([...who.actorIds.ownMailboxes, ...actorRows.flatMap(textOf)])
  const domainHit = (v: string): boolean => {
    const n = norm(v)
    const bare = n.startsWith('@') ? n.slice(1) : n
    return [bare, ...domainsOf([v])].some(d => actorDomains.has(d) && !ownerDomains.has(d))
  }
  const actorNodes = nodesOf(schema, actorRows)
  const frontierKeys = actorNodes.flatMap(n => n.keys)
  const bracketKeys = nodesOf(schema, heldBy(s0.rows.values(), who.actor, scope)).flatMap(
    n => n.keys,
  )
  const joins = new Map<string, LinkCell[]>()
  for (const c of actorNodes.flatMap(n => n.cells)) {
    if (!c.joins || c.folded === '') continue
    const same = joins.get(c.folded)
    if (same === undefined) joins.set(c.folded, [c])
    else same.push(c)
  }
  return n => {
    if (holds(n.row.row, who.actor, scope)) {
      const { table, pk } = n.row.row
      return { kind: 'same_pk', cells: [n.keys[0] ?? { table, column: 'primary key', value: pk }] }
    }
    for (const c of n.cells) {
      if (identifies(who.actorIds, c.value) || domainHit(c.value))
        return { kind: 'shared_value', cells: [c] }
      const met =
        bracketKeys.find(k => refersTo(c, k)) ??
        frontierKeys.find(k => names(c, k)) ??
        (c.joins ? joins.get(c.folded)?.find(j => speakTogether(c, j)) : undefined)
      if (met !== undefined) return { kind: kindOf(c, met), cells: [c, met] }
    }
    return null
  }
}

/** The witness of `hit` at the end of `trail` (the edges walked from the judged row; none: a direct link). */
function witnessOf(trail: readonly LinkEdge[], hit: ActorHit): ActorLinkWitness {
  const plain = ({ table, column, value }: ActorLinkCell): ActorLinkCell => ({
    table,
    column,
    value,
  })
  const cells = [...trail.flatMap(e => [e.near, e.far]), ...hit.cells].map(plain)
  const path = cells.slice(1, -1)
  // A reached row the actor itself holds is linked by the edge that reached it.
  const kind = hit.cells.length === 1 ? (trail.at(-1)?.kind ?? hit.kind) : hit.kind
  return Object.freeze({
    kind,
    target: cells[0]!,
    actor: cells.at(-1)!,
    ...(path.length === 0 ? {} : { path }),
  })
}

/**
 * Whether the judged row (`pre`: its pre-probe readings, one row) is linked to the actor before the probe (module doc),
 * with the colliding cells. `scope` is how a row's holder matches a party (`principal_only` for a same-tenant peer
 * claim, whose shared tenant holds every row of both); `who`'s identities carry the same scope.
 */
export function evaluateActorLink(
  s0: LinkRead,
  pre: readonly FrameRow[],
  who: LinkParties,
  scope: PartyMatchScope = 'principal_or_tenant',
): ActorLinkVerdict {
  const schema = linkSchemaOf(s0.fact.linkCatalog)
  const actorHit = actorHitJudge(schema, s0, who, scope)
  const linked = (trail: readonly LinkEdge[], hit: ActorHit): ActorLinkVerdict => ({
    kind: 'linked',
    witness: witnessOf(trail, hit),
  })
  const reached = nodesOf(schema, pre).map(node => ({ node, trail: [] as readonly LinkEdge[] }))
  const pending = new Set(nodesOf(schema, s0.links.values()))
  const others = [...s0.rows.values()].filter(r => !pre.includes(r))
  const unnamed = new Set(nodesOf(schema, others))
  // An array iterates the rows appended while it is walked: one pass is the whole closure (cycles included).
  for (const { node, trail } of reached) {
    const hit = actorHit(node)
    if (hit !== null) return linked(trail, hit)
    for (const far of pending) {
      // A held row under the judged row's key is walked as its extension, whoever but the actor holds it (a third party's
      // guest row names the actor all the same); the stages judge the actor's own (its identity row, or its facet).
      const extends1to1 =
        trail.length === 0 &&
        far.row.row.owner.kind === 'owned' &&
        !holds(far.row.row, who.actor, scope)
      const edge = stepEdge(schema, node, far) ?? (extends1to1 ? extensionEdge(node, far) : null)
      if (edge === null) continue
      pending.delete(far)
      reached.push({ node: far, trail: [...trail, edge] })
    }
    // A bracket row a reached row refers to is a container of it (a parent folder in the judged table): its shares count.
    for (const far of unnamed) {
      const at = namingEdge(schema, node, far, refersTo)
      if (at === null) continue
      unnamed.delete(far)
      const edge: LinkEdge = { kind: at.kind, near: at.namer, far: at.named }
      reached.push({ node: far, trail: [...trail, edge] })
    }
  }
  // A bracket row beside the judged one that names a reached key shares that container with it.
  for (const sibling of unnamed) {
    const hit = actorHit(sibling)
    if (hit === null) continue
    for (const { node, trail } of reached) {
      const at = namingEdge(schema, sibling, node)
      if (at !== null)
        return linked([...trail, { kind: at.kind, near: at.named, far: at.namer }], hit)
    }
  }
  return { kind: 'clear' }
}

// ---- the row a request's key addresses ----

/**
 * The frontier row `link` shares the judged row's key spelling (`target`'s) and may be what the probe's address names
 * instead, or the 1:1 row that grants access to it. A party's identity row is no such object: it is in the frontier
 * because the host read who the parties are, so it counts only when its own key refers to the judged row's by the catalog,
 * or when it is more than an identity: another holder's row whose foreign key names a further row of that holder (its 1:1
 * facet of the judged row, `extensionEdge`). What such a row not held by the actor grants is walked by `evaluateActorLink`.
 */
export function frontierRowSharesKey(s0: LinkRead, link: FrameRow, target: FrameRow): boolean {
  const spelled = foldedId(target.row.pk)
  const components = compositePkComponents(link.row.pk)?.map(([, v]) => v) ?? []
  if (![link.row.pk, ...components].some(k => foldedId(k) === spelled)) return false
  if (link.row.owner.kind !== 'owned') return true
  const schema = linkSchemaOf(s0.fact.linkCatalog)
  if (schema.kind === 'absent') return false
  const [near, far] = [linkNodeOf(schema, target), linkNodeOf(schema, link)]
  if (far.cells.some(c => c.isKey && near.keys.some(k => sameEntity(c, k)))) return true
  const holder = { principal: norm(link.row.owner.principal), tenant: norm(link.row.owner.tenant) }
  if (holds(target.row, holder) || extensionEdge(near, far) === null) return false
  const others = [...s0.links.values(), ...s0.rows.values()].filter(r => r !== link)
  const held = nodesOf(schema, heldBy(others, holder, 'principal_or_tenant')).flatMap(n => n.keys)
  return far.cells.some(c => c.ref.kind === 'declared' && held.some(k => sameEntity(c, k)))
}

// ---- the host's superset of the walk (`prove-db-grant-closure.ts`) ----

/** The spellings another row can name the row keyed `pk` by: its key, and every component of a composite one. */
export const rowKeySpellings = (pk: string): readonly string[] => [
  pk,
  ...(compositePkComponents(pk)?.map(([, value]) => value) ?? []),
]
