/**
 * Multi-hop FK ownership walk of lab DB seed adoption (`layer: runtime`, `lab-db-seed-adoption.ts` sibling): settles a
 * located marker row whose own declared FKs reach no owner row (`owner_fk_unproven` at hop 1) from the live DB's
 * declared FK graph alone (never a table or column name), and proves each direct non-owner principal FK parent of a
 * located row owner-anchored (`principal_parent` start: rule 3's shared-parent guard, the parent's own FK-ancestor
 * closure alone, never re-entering the marker row):
 *   - a composite FK is walked through its component referencing the parent's single primary key, and only from a row
 *     whose every component is non-NULL (`MATCH SIMPLE`: a partly NULL tuple references nothing, so it proves nothing);
 *   - the walk starts at the marker row's outbound FK parents and, for every table `J` holding an FK to
 *     the marker row's table, at each `J` row referencing the marker row (membership: `item <- J -> parent`): a
 *     single-primary-key `J` row is entered itself, so a persona's own row pointing straight at the marker row (an
 *     identity row, or a row whose ancestry reaches a persona) is an anchor of the walk like any parent, and a
 *     composite-key `J` row contributes its other outbound FK parents; only the marker row itself is entered through
 *     such an inbound edge;
 *   - every reached row continues through its own outbound FKs to single-primary-key parents (`child.fk -> parent.pk`),
 *     so the walk is the row's finite FK-ancestor closure: each row is entered once (cycle-safe, no depth cap), and an
 *     owner / foreign anchor row ends its branch;
 *   - every reached row past hop 1 also reads each pure FK link table referencing it (`row <- L -> far`, `isPureLink`:
 *     catalog metadata only) and classifies L's far rows without entering them: any foreign anchor refuses, and the
 *     link proves ownership only when EVERY far row of L for that row is one of the owner's tenant roots (never the
 *     owner's identity row: a bookmark / favorite / like row is no tenant ownership), else it proves nothing; a link
 *     proof also reads the row's every other inbound referrer exactly as the marker row's membership (a single-primary-key
 *     row entered itself, a key-less / composite-key row's other outbound FK parents entered), so a row another tenant
 *     reaches through a sibling share is never one owner's private object;
 *   - the row is `owned` only when the walk reaches an owner anchor and NO foreign anchor (a row both tenants reach is
 *     shared, never one owner's private object); a foreign anchor anywhere refuses `owner_fk_foreign`, no anchor at all
 *     `owner_fk_unproven` (`U6`);
 *   - while an outsider persona is unresolved (`OutsiderGuard` `unresolved`), a reached non-owner row of a principal
 *     table ends its branch as `owner_fk_unproven` (`U4`: it may be that outsider's identity / tenant-root row), and only
 *     a reached owner tenant root (never the owner's identity row alone) makes the row `owned` (else `U5`).
 * An `owned` outcome carries its walked `lineage`: the BFS chain of entered rows from the walk's first hop to the owner
 * anchor that proved it (the owner tenant root under an unresolved guard; a pure-link-proved row ends its own chain), so
 * a `>= 2`-hop owner (`child -> container -> tenant`) keeps every intermediate ancestor the walk vetted (each reached row
 * of the closure is checked for a foreign anchor, so a shared intermediate container is never `owned`).
 * An `owner_fk_unproven` outcome also names the tables that stopped the proof (`blockedTables`, telemetry only): `U4`
 * the reached non-owner principal rows' tables, `U5` / `U6` every table the walk reached.
 * The walk costs one batched engine read for the membership rows plus one per ancestor depth, shared by every request.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { DbPlant, DbRowRef, DbRowSelect, DbSchemaGraph, DbTableSchema } from './db-plant.ts'
import {
  cellReader,
  type DbKeyedForeignKey,
  fkColumnsOf,
  fkHeld,
  fkParentPk,
  singlePkOf,
  unwalkableFksOf,
  walkableFksOf as outbound,
} from './db-plant-reads.ts'

/** Row identity key shared by the adoption checks (`[table, pk]`, the catalog's text form of the key). */
export const rowKey = (r: DbRowRef): string => JSON.stringify([r.table, r.pk])

/**
 * How unresolved outsider personas constrain the walk: none (`all_resolved`: every outsider's anchors are known), or
 * some (`unresolved`): the principal tables (holding any resolved persona's identity row or proven tenant root) whose
 * non-owner rows may be the unresolved outsider's.
 */
export type OutsiderGuard =
  | { readonly kind: 'all_resolved' }
  | { readonly kind: 'unresolved'; readonly principalTables: ReadonlySet<string> }

/**
 * A request's anchor rows by `rowKey`: the owner's identity + exclusive tenant roots (`own`), those tenant roots alone
 * (`ownRoots`: the only anchors an unresolved-outsider walk or a pure link may prove ownership by), every foreign anchor.
 */
export interface OwnershipAnchors {
  readonly own: ReadonlySet<string>
  readonly ownRoots: ReadonlySet<string>
  readonly foreign: ReadonlySet<string>
  readonly outsiders: OutsiderGuard
}

/**
 * Where one walk starts:
 *   - `marker_row`: the located row itself (its hop-1 FKs proved no owner): its outbound FK parents read from `cells`
 *     (every declared FK column selected) and the rows referencing it (membership);
 *   - `principal_parent`: one direct non-owner principal FK parent of the located row, entered itself and followed
 *     through its own FK-ancestor closure only (rule 3: a row shared under a parent no owner anchor reaches is no one
 *     owner's).
 */
export type WalkStart =
  | { readonly kind: 'marker_row'; readonly cells: ReadonlyMap<string, string | null> }
  | { readonly kind: 'principal_parent'; readonly parent: DbRowRef }

/** One walk over a located marker row (`row`: never re-entered by any walk of it). */
export interface OwnershipWalkInput {
  readonly row: DbRowRef
  readonly start: WalkStart
  readonly anchors: OwnershipAnchors
}

/**
 * Why a walked row stays `owner_fk_unproven` (the walk-owned slice of the adoption's `OwnerFkUnprovenReason`):
 *   - `U4`: an outsider is unresolved and the walk reached a non-owner row of a principal table (may be the outsider's);
 *   - `U5`: an outsider is unresolved and the walk reached no owner tenant root (at most the owner's identity row, which
 *     alone proves nothing while the outsider's anchors are unknown);
 *   - `U6`: every outsider is resolved, but the walk reached no anchor at all (a dead end, an undeclared / polymorphic
 *     link, an impure link table, or a pure link table not exclusively to owner tenant roots).
 */
export type WalkUnprovenReason = 'U4' | 'U5' | 'U6'

export type OwnershipWalkOutcome =
  | {
      readonly kind: 'owned'
      /** The walked chain, first hop first, ending at the proving owner anchor (module doc; never the walked row). */
      readonly lineage: readonly DbRowRef[]
    }
  | { readonly kind: 'owner_fk_foreign' }
  | {
      readonly kind: 'owner_fk_unproven'
      readonly unprovenReason: WalkUnprovenReason
      /** Sorted distinct tables that stopped the proof (module doc; telemetry only, never a verdict input). */
      readonly blockedTables: readonly string[]
    }

type Rows = readonly (readonly (string | null)[])[]

/**
 * A pure FK link table, read from catalog metadata alone: at least two distinct walkable FK columns, every column held by
 * a walkable FK and no unwalkable composite one (so a declared primary key is all FK columns, and a key-less join table
 * holds only FK columns). Any other column (a surrogate key, a role / flag / status / timestamp) makes the table an
 * entity of its own.
 */
function isPureLink(graph: DbSchemaGraph, t: DbTableSchema): boolean {
  const fks = outbound(graph, t)
  const held = new Set(fkColumnsOf(fks))
  return (
    unwalkableFksOf(graph, t).every(f => f.columns.length === 1) &&
    new Set(fks.map(f => f.key.column)).size >= 2 &&
    [...t.columns.keys()].every(c => held.has(c))
  )
}

/** Parent rows named by `fks` in one row's cells (an FK with a NULL component names nothing). */
const parentsOf = (
  fks: readonly DbKeyedForeignKey[],
  cell: (column: string) => string | null,
): DbRowRef[] =>
  fks.flatMap(fk => {
    const pk = fkParentPk(fk, cell)
    return pk === null ? [] : [{ table: fk.refTable, pk }]
  })

/** Selects issued as ONE batched read, each feeding its consumers; a refusal or missing outcome is a host breach. */
async function runSelects(
  plant: DbPlant,
  batch: readonly Select[],
  signal: AbortSignal,
): Promise<void> {
  if (batch.length === 0) return
  const outcomes = await plant.selectRows(
    batch.map(b => b.req),
    signal,
  )
  for (const [at, { req, sink }] of batch.entries()) {
    const out = outcomes[at]
    if (out === undefined || out.kind === 'refused')
      throw new Error(`seed adoption: ${req.table} ownership walk select refused`)
    sink(out.rows)
  }
}

type Select = { readonly req: DbRowSelect; readonly sink: (rows: Rows) => void }

interface WalkState {
  /** Every entered row by key, with the row it was entered from (`null`: a first hop of the walk). */
  readonly visited: Map<string, { readonly ref: DbRowRef; readonly from: string | null }>
  /** Owner anchors in BFS order (`root`: an owner tenant root, or a row a pure link proved). */
  readonly anchors: { readonly key: string; readonly root: boolean }[]
  /** Tables of every reached row (the marker row excluded) and of every non-owner principal row that blocked. */
  readonly reached: Set<string>
  readonly blocked: Set<string>
  own: boolean
  ownRoot: boolean
  foreign: boolean
  unproven: boolean
}

const unproven = (
  unprovenReason: WalkUnprovenReason,
  tables: ReadonlySet<string>,
): OwnershipWalkOutcome => ({
  kind: 'owner_fk_unproven',
  unprovenReason,
  blockedTables: [...tables].sort(),
})

/**
 * Classifies one pure link table's far rows of one reached row (module doc): a foreign anchor refuses, a non-owner
 * principal row refuses as unproven while an outsider is unresolved, and only an exclusive owner-tenant-root far side
 * proves ownership (the far rows are never entered).
 */
function linkFar(s: WalkState, anchors: OwnershipAnchors, far: readonly DbRowRef[]): boolean {
  const { own, ownRoots, foreign, outsiders } = anchors
  const keys = far.map(rowKey)
  for (const r of far) s.reached.add(r.table)
  const blocking =
    outsiders.kind === 'unresolved'
      ? far.filter((r, i) => !own.has(keys[i]!) && outsiders.principalTables.has(r.table))
      : []
  if (keys.some(k => foreign.has(k))) s.foreign = true
  else if (blocking.length > 0) {
    s.unproven = true
    for (const r of blocking) s.blocked.add(r.table)
  } else return keys.length > 0 && keys.every(k => ownRoots.has(k))
  return false
}

/**
 * The selects reading every row referencing `ref` through a declared FK of a table `via` passes (membership): a
 * single-primary-key referencing row is entered itself, a key-less / composite-key one names its other outbound FK
 * parents.
 */
function inbound(
  graph: DbSchemaGraph,
  ref: DbRowRef,
  via: (t: DbTableSchema) => boolean,
  enter: (next: DbRowRef) => void,
): Select[] {
  const out: Select[] = []
  for (const [name, j] of graph.tables) {
    if (!via(j)) continue
    const fks = outbound(graph, j)
    const jPk = singlePkOf(graph, name)
    for (const from of fks.filter(f => f.refTable === ref.table)) {
      const held = fkColumnsOf([from])
      if (jPk !== null) {
        // The referencing row itself is walked: an anchor (a foreign persona's row) ends the branch, else its parents.
        // A row whose key cell is NULL cannot be entered: its other FK parents are, like a key-less row's.
        const to = fks.filter(f => f !== from)
        const columns = [jPk, ...new Set([...held, ...fkColumnsOf(to)])] as const
        out.push({
          req: { table: name, key: [[from.key.column, ref.pk]], columns },
          sink: rows => {
            for (const r of rows) {
              const cell = cellReader(columns, r)
              if (!fkHeld(from, cell)) continue
              if (r[0] != null) enter({ table: name, pk: r[0] })
              else for (const next of parentsOf(to, cell)) enter(next)
            }
          },
        })
        continue
      }
      const to = fks.filter(f => f !== from)
      const [first, ...rest] = fkColumnsOf(to)
      if (first === undefined) continue
      const columns = [first, ...rest, ...held] as const
      out.push({
        req: { table: name, key: [[from.key.column, ref.pk]], columns },
        sink: rows => {
          for (const cell of rows.map(r => cellReader(columns, r)))
            if (fkHeld(from, cell)) for (const next of parentsOf(to, cell)) enter(next)
        },
      })
    }
  }
  return out
}

/**
 * The selects continuing the walk from one non-anchor reached row: its FK parents, every pure link's far rows, and (when
 * a pure link references the row's table) its other inbound referrers, entered only once a link proves ownership
 * (`settle`, run after the batch).
 */
function continuations(
  graph: DbSchemaGraph,
  links: readonly (readonly [string, DbTableSchema])[],
  ref: DbRowRef,
  s: WalkState,
  anchors: OwnershipAnchors,
  enter: (next: DbRowRef) => void,
  settle: (run: () => void) => void,
): Select[] {
  const t = graph.tables.get(ref.table)!
  const key = rowKey(ref)
  const out: Select[] = []
  const up = outbound(graph, t)
  const [first, ...rest] = fkColumnsOf(up)
  if (first !== undefined) {
    const columns = [first, ...rest] as const
    out.push({
      req: { table: ref.table, key: [[singlePkOf(graph, ref.table)!, ref.pk]], columns },
      // Keyed by its primary key: no row (a dangling FK) names no parent.
      sink: rows => {
        if (rows.length > 1)
          throw new Error(`seed adoption: ${ref.table} primary key is not unique`)
        for (const r of rows) for (const next of parentsOf(up, cellReader(columns, r))) enter(next)
      },
    })
  }
  let proved = false
  for (const [via, l] of links) {
    const fks = outbound(graph, l)
    for (const from of fks.filter(f => f.refTable === ref.table)) {
      const to = fks.filter(f => f !== from)
      const [head, ...tail] = fkColumnsOf(to)
      if (head === undefined) continue
      const columns = [head, ...tail, ...fkColumnsOf([from])] as const
      out.push({
        req: { table: via, key: [[from.key.column, ref.pk]], columns },
        sink: rows => {
          // A link row with a NULL component never proves ownership, yet its far rows still refuse a shared one.
          const cells = rows.map(r => cellReader(columns, r))
          const owned = linkFar(
            s,
            anchors,
            cells.flatMap(cell => parentsOf(to, cell)),
          )
          proved ||= owned && cells.every(cell => fkHeld(from, cell))
        },
      })
    }
  }
  if (!links.some(([, l]) => outbound(graph, l).some(f => f.refTable === ref.table))) return out
  // A link proves ownership only if no sibling inbound share reaches another tenant: read every other referrer.
  const siblings: DbRowRef[] = []
  const pure = new Set(links.map(([, l]) => l))
  out.push(
    ...inbound(
      graph,
      ref,
      j => !pure.has(j),
      next => siblings.push(next),
    ),
  )
  settle(() => {
    if (!proved) return
    s.own = true
    s.ownRoot = true
    s.anchors.push({ key, root: true })
    for (const next of siblings) enter(next)
  })
  return out
}

/** The entered chain ending at `key`, first hop first (cycle-safe: each row is entered once, from an earlier row). */
function lineageTo(s: WalkState, key: string): DbRowRef[] {
  const chain: DbRowRef[] = []
  for (let at: string | null = key; at !== null;) {
    const v = s.visited.get(at)
    if (v === undefined) throw new Error('seed adoption: owned walk lost a row of its lineage')
    chain.push(v.ref)
    at = v.from
  }
  return chain.reverse()
}

/** The owned outcome through the first anchor `pick` admits (BFS order: the shortest walked chain). */
function ownedBy(
  s: WalkState,
  pick: (a: WalkState['anchors'][number]) => boolean,
): OwnershipWalkOutcome {
  const anchor = s.anchors.find(pick)
  if (anchor === undefined) throw new Error('seed adoption: owned walk recorded no anchor')
  return { kind: 'owned', lineage: lineageTo(s, anchor.key) }
}

/** One walk's verdict: a foreign anchor, then an unproven principal row, refuses; else the guard's owner anchor owns. */
function verdict(s: WalkState, guard: OutsiderGuard): OwnershipWalkOutcome {
  if (s.foreign) return { kind: 'owner_fk_foreign' }
  if (s.unproven) return unproven('U4', s.blocked)
  switch (guard.kind) {
    case 'all_resolved':
      return s.own ? ownedBy(s, () => true) : unproven('U6', s.reached)
    case 'unresolved':
      return s.ownRoot ? ownedBy(s, a => a.root) : unproven('U5', s.reached)
    default:
      return assertNever(guard, 'OutsiderGuard')
  }
}

/** Every input's multi-hop ownership outcome (aligned with `inputs`; module doc). */
export async function walkOwnership(
  plant: DbPlant,
  graph: DbSchemaGraph,
  inputs: readonly OwnershipWalkInput[],
  signal: AbortSignal,
): Promise<OwnershipWalkOutcome[]> {
  const state = inputs.map((i): WalkState => ({
    visited: new Map([[rowKey(i.row), { ref: i.row, from: null }]]),
    anchors: [],
    reached: new Set<string>(),
    blocked: new Set<string>(),
    own: false,
    ownRoot: false,
    foreign: false,
    unproven: false,
  }))
  const links = [...graph.tables].filter(([, t]) => isPureLink(graph, t))
  /** `from`: the key of the row it was reached from (`null`: a first hop). */
  type Step = { readonly at: number; readonly ref: DbRowRef; readonly from: string | null }
  let frontier: Step[] = []
  const membership: Select[] = []
  for (const [at, { row, start }] of inputs.entries()) {
    const t = graph.tables.get(row.table)
    if (t === undefined) throw new Error(`seed adoption: ${row.table} left the catalog`)
    switch (start.kind) {
      case 'principal_parent':
        frontier.push({ at, ref: start.parent, from: null })
        continue
      case 'marker_row':
        break
      default:
        return assertNever(start, 'WalkStart')
    }
    for (const ref of parentsOf(outbound(graph, t), c => start.cells.get(c) ?? null))
      frontier.push({ at, ref, from: null })
    membership.push(
      ...inbound(
        graph,
        row,
        () => true,
        ref => frontier.push({ at, ref, from: null }),
      ),
    )
  }
  await runSelects(plant, membership, signal)
  while (frontier.length > 0) {
    const level = frontier
    frontier = []
    const batch: Select[] = []
    const settles: (() => void)[] = []
    for (const { at, ref, from } of level) {
      const s = state[at]!
      const key = rowKey(ref)
      if (s.foreign || s.visited.has(key)) continue
      s.visited.set(key, { ref, from })
      s.reached.add(ref.table)
      const anchors = inputs[at]!.anchors
      const { own, ownRoots, foreign, outsiders } = anchors
      if (foreign.has(key)) s.foreign = true
      else if (own.has(key)) {
        s.own = true
        s.ownRoot ||= ownRoots.has(key)
        s.anchors.push({ key, root: ownRoots.has(key) })
      } else if (outsiders.kind === 'unresolved' && outsiders.principalTables.has(ref.table)) {
        s.unproven = true
        s.blocked.add(ref.table)
      } else
        batch.push(
          ...continuations(
            graph,
            links,
            ref,
            s,
            anchors,
            next => frontier.push({ at, ref: next, from: key }),
            run => settles.push(run),
          ),
        )
    }
    await runSelects(plant, batch, signal)
    for (const run of settles) run()
  }
  return state.map((s, at) => verdict(s, inputs[at]!.anchors.outsiders))
}
