/**
 * Lab DB seed adoption (`layer: runtime`, `lab-db-plant-startup.ts` sibling): attests PRE-EXISTING seed rows (a lab's
 * own SQL fixtures that already hold an operator-declared host-grammar marker) as lossless `PlantedRowCustody`, so a
 * private object the scan never created over HTTP still carries host DB custody (`persona.plantedRows`).
 *
 * The operator only names `{ persona, plaintext }`; the host never trusts that string. A marker is adopted only when the
 * live lab DB itself proves every fact the custody row states, through the same `DbPlant` port and SANDBOX-RULE argv
 * the startup plant uses (read-only selects, nothing is written):
 *   1. the marker matches the host marker grammar (`HOST_MARKER_RE`: a `kovo_tc_` / `kovo_rb_` high-entropy token);
 *   2. exactly ONE row of ONE lab database holds it as the whole value of a text cell (binary-exact lookup over every
 *      text / JSON column of every table, each read in its engine text form); a row of a table with no single-column
 *      primary key (composite key / none) is named by its single-column UNIQUE key and refuses `row_unkeyed` without
 *      one (`lab-db-seed-adoption-keyed.ts`: still a located row, so never absent nor ignored); a row holding it in
 *      several columns adopts the first of them by column name (one row, one owner: the column is only the readback
 *      cell). Several rows (`row_ambiguous`) narrow to one only from host-read facts: EVERY located row is proven the
 *      owner's (rules 3-6 each) and ONE of them is the declared FK parent every other located row reaches through FK
 *      edges among their own cells (an object and its owner-only dependents), or the owner's own host-`2xx` readback of
 *      an operator-declared route shows the marker on exactly ONE of them (`lab-db-seed-adoption-owner-readback.ts`);
 *      anything else stays ambiguous. Only when
 *      NO row of that
 *      database holds it whole, the one fallback is a binary containment lookup (`lookupContainingKeys`) under the
 *      same uniqueness rules: exactly one row may contain it at all, and in exactly one column it must stand as a
 *      whole host-marker-alphabet token (`[A-Za-z0-9_-]` run: `uploads/<marker>.pdf`, `Title: <marker>`), never
 *      as the prefix of a longer token;
 *   3. the row is owned by the persona: it IS the persona's resolved identity row (`resolveIdentities`) or one of its
 *      1:1 facets, or one of its declared single-column FKs references one of those rows or one of the persona's proven
 *      exclusive tenant roots, and EVERY other direct FK parent that is a non-owner row of a principal table is itself
 *      owner-anchored: its own FK-ancestor walk (`principal_parent`, `lab-db-seed-adoption-fk-walk.ts`) reaches an
 *      owner anchor and no foreign anchor (a row shared under a non-owner parent is never one owner's: `U7` / rule 4);
 *   4. no declared FK of the row references another persona's identity row, or a tenant root of a persona outside the
 *      owner's tenant (a shared / foreign row is never one owner's private object);
 *   5. only when rule 3 finds no owner FK, the row's multi-hop FK-ancestor walk (`lab-db-seed-adoption-fk-walk.ts`)
 *      must reach an owner anchor and no foreign anchor of rule 4 (such a row carries no direct owner FK edge, so its
 *      `fkParents` is empty), and rule 3's non-owner principal parents must each be owner-anchored all the same;
 *   6. while a persona outside the owner's tenant has no resolved identity row, its own identity / tenant-root row is
 *      unknown: the row itself, a direct FK parent (rule 3), or any walked row (rule 5) that is a non-owner row of a
 *      principal table (one holding a resolved persona's identity row or proven tenant root) refuses
 *      `owner_fk_unproven` (it may be the unresolved outsider's: never assumed either way), and the walk must reach
 *      one of the owner's proven tenant roots (the owner's identity row alone proves nothing). A direct owner FK
 *      never outranks this: a row shared with the unresolved outsider (e.g. its creator row) is not one owner's.
 * Any doubt refuses with a typed reason (nothing is emitted; an `owner_identity_unresolved` row also names the owner's
 * underlying identity refusal as `identityReason`, an `owner_fk_unproven` row its `U1`-`U6` sub-reason as
 * `unprovenReason`: `OwnerFkUnprovenReason`, and what blocked it as `blockedBy`: `OwnerFkBlockedBy`); a marker found
 * in several databases is ambiguous. A discovered candidate database that fails introspection (an unreachable sidecar)
 * is isolated (`partitionReachableDatabases`), never trusted: no row of it is ever read, it is reported as a warning
 * in `unreachable`, and the reachable databases are still verified so their own refusals stand. A discovery gap (a
 * container or server whose databases could not even be enumerated) is reported the same way. While either stands,
 * neither an adoption nor an absence is provable (`database_unverified`): the unchecked database may hold the marker
 * too, possibly in a foreign owner's row, so rule 2's cross-database uniqueness stays unproven
 * (cross-database entry: `runLabSeedAdoption`, `lab-db-seed-adoption-run.ts`).
 */
import {
  sealPlantedRow,
  type PersonaPlantedRow,
  type PlantedFkEdge,
  type SealedPlantedRow,
} from '../../../domain/persona.ts'
import { assertNever } from '../../../shared/run-status.ts'
import {
  type DbKeyLookup,
  type DbKeyLookupOutcome,
  type DbPlant,
  type DbPlantExecutor,
  type DbRowRef,
  type DbSchemaGraph,
  type DbTableSchema,
} from './db-plant.ts'
import { fkColumnsOf, singlePkOf } from './db-plant-reads.ts'
import { resolveIdentities } from './lab-db-plant-identity.ts'
import {
  narrowByOwnerReadback,
  type OwnerReadbackPort,
} from './lab-db-seed-adoption-owner-readback.ts'
import {
  walkOwnership,
  type OwnershipWalkInput,
  type OwnershipWalkOutcome,
} from './lab-db-seed-adoption-fk-walk.ts'
import {
  combineWalks,
  fkEdgesOf,
  ownerAnchorsOf,
  ownership,
  requestVerdict,
  walkStartsOf,
  type Hit,
  type OwnershipRefusal,
  type Refusal,
} from './lab-db-row-ownership.ts'
import {
  lookupMultiColumnKeyRows,
  markerColumns,
  type MultiColumnKeyHit,
} from './lab-db-seed-adoption-keyed.ts'
import {
  type LabDbPlantSkipReason,
  type LabDbScope,
  type LabPlantPersona,
} from './lab-db-plant-startup.ts'

export type {
  LabSeedAdoptionRefusal,
  OwnerFkBlockedBy,
  OwnerFkUnprovenReason,
  Refusal,
} from './lab-db-row-ownership.ts'

/** One operator adoption request: the persona that owns a pre-existing seed row holding `plaintext`. */
export interface LabSeedAdoptionRequest {
  readonly persona: string
  readonly plaintext: string
}

/** How the adopted cell holds the marker: its whole value, or one standalone token of a longer value (rule 2). */
export type MarkerMatch = 'whole_cell' | 'embedded_token'

/** One request's outcome (the marker plaintext itself is never part of a report row). */
export type LabSeedAdoptionRow =
  | {
      readonly persona: string
      readonly status: 'adopted'
      readonly table: string
      readonly pkCol: string
      readonly markerCol: string
      readonly pk: string
      readonly markerMatch: MarkerMatch
    }
  | ({
      readonly persona: string
      readonly status: 'refused'
      /** The table the refused marker was located in (`null`: never located in one table). */
      readonly table: string | null
    } & Refusal)

export type LabSeedAdoptionOutcome =
  | {
      readonly kind: 'adopted'
      readonly rows: readonly LabSeedAdoptionRow[]
      /** Host custody only (persona files); never printed. Each owner's adopted row handles. */
      readonly adoptedRowsByPersona: ReadonlyMap<string, readonly PersonaPlantedRow[]>
      /**
       * Candidate databases / containers never checked: discovery gaps and isolated sidecar warnings
       * (`<engine>@<container>:<db>: <reason>`). Non-empty: no request is adopted or proven absent.
       */
      readonly unreachable: readonly string[]
    }
  | { readonly kind: 'skipped'; readonly reason: LabDbPlantSkipReason; readonly detail: string }

export interface LabSeedAdoptionInput {
  readonly exec: DbPlantExecutor
  readonly scope: LabDbScope
  /** Every bundle persona (the owner AND the foreign-reference witnesses). */
  readonly personas: readonly LabPlantPersona[]
  readonly requests: readonly LabSeedAdoptionRequest[]
  /** The operator's per-marker owner readback route (`row_ambiguous` host-`2xx` narrowing), or none declared. */
  readonly ownerReadback: OwnerReadbackPort
  readonly signal: AbortSignal
}

/** A lossless adopted custody row (the sealed `PersonaPlantedRow` custody variant). */
type AdoptedRow = SealedPlantedRow

type Refused<R extends Refusal> = { readonly kind: 'refused' } & R & {
    /** The located row's table (`null`: the marker matched rows of several tables). */
    readonly table: string | null
  }

/** One located row's ownership answer: the attested custody row, or why it is not proven the owner's. */
type OwnershipAdoption =
  | { readonly kind: 'row'; readonly row: AdoptedRow; readonly match: MarkerMatch }
  | Refused<OwnershipRefusal>

/** One database's verdict for one request: the attested custody row, absent here, or a typed refusal. */
export type DbAdoption = OwnershipAdoption | { readonly kind: 'absent' } | Refused<Refusal>

const ABSENT: DbAdoption = { kind: 'absent' }
const refused = <R extends Refusal>(refusal: R, table: string | null): Refused<R> => ({
  kind: 'refused',
  ...refusal,
  table,
})

/** True when `cell` holds `marker` the way `match` names (rule 2): the whole value, or one whole alphabet token. */
function cellHolds(cell: string | null | undefined, marker: string, match: MarkerMatch): boolean {
  if (cell === null || cell === undefined) return false
  switch (match) {
    case 'whole_cell':
      return cell === marker
    case 'embedded_token':
      // @syntactic-regex: canary `HOST_MARKER_RE` — split at every char outside the host marker alphabet `[A-Za-z0-9_-]`
      return cell !== marker && cell.split(/[^A-Za-z0-9_-]+/).includes(marker)
    default:
      return assertNever(match, 'MarkerMatch')
  }
}

type Tables = readonly (readonly [string, DbTableSchema])[]

/** Every value's located rows over every marker-bearing table through one batched `lookup` read. */
async function lookupRows(
  lookup: (reqs: readonly DbKeyLookup[], signal: AbortSignal) => Promise<DbKeyLookupOutcome[]>,
  graph: DbSchemaGraph,
  tables: Tables,
  values: readonly string[],
  signal: AbortSignal,
): Promise<DbRowRef[][]> {
  const lookups: DbKeyLookup[] = values.flatMap(value =>
    tables.map(([table]) => ({ table, columns: markerColumns(graph, table), values: [value] })),
  )
  const found = lookups.length === 0 ? [] : await lookup(lookups, signal)
  return values.map((_, i) =>
    tables.flatMap(([table], j) => {
      const o = found[i * tables.length + j]
      if (o === undefined || o.kind === 'refused')
        throw new Error(`seed adoption: ${table} lookup refused`)
      return o.keys.map(pk => ({ table, pk }))
    }),
  )
}

/** A located row awaiting its walk verdicts (rules 3 and 5): every input must walk to `owned`. */
interface PendingWalk {
  readonly kind: 'walk'
  /** The marker row's own walk first (when hop 1 found no owner FK), then one walk per shared principal parent. */
  readonly inputs: readonly OwnershipWalkInput[]
  /** Seals the located row only once every walk proved it `owned` (never sealed ahead of the walk verdict). */
  readonly seal: () => AdoptedRow
  readonly table: string
  readonly match: MarkerMatch
  readonly unresolvedOutsiders: readonly string[]
}

/** The walked row's verdict (`combineWalks`): owned adopts with its direct owner FK edges, if any; else the refusal. */
function walkedVerdict(
  pending: PendingWalk,
  walked: readonly OwnershipWalkOutcome[],
): OwnershipAdoption {
  const table = pending.table
  const w = combineWalks(
    pending.inputs.map(i => i.start),
    walked,
  )
  switch (w.kind) {
    case 'owned':
      return { kind: 'row', row: pending.seal(), match: pending.match }
    case 'owner_fk_foreign':
      return refused({ reason: 'owner_fk_foreign' }, table)
    case 'owner_fk_unproven': {
      const blockedBy = {
        unresolvedOutsiders: pending.unresolvedOutsiders,
        tables: w.blockedTables,
      }
      return refused({ reason: w.kind, unprovenReason: w.unprovenReason, blockedBy }, table)
    }
    default:
      return assertNever(w, 'WalkedCustody')
  }
}

/**
 * A request's verdict over its located hits and unkeyed rows (`requestVerdict`, `lab-db-row-ownership.ts`): several
 * rows narrow only to an all-owned FK-dominant root, else the owner's host-`2xx` readback (`narrowByOwnerReadback`).
 */
async function adoptionVerdict(
  hits: readonly Hit<DbAdoption>[],
  unkeyed: readonly string[],
  wire: (owned: readonly Hit<DbAdoption>[]) => Promise<Hit<DbAdoption> | null>,
): Promise<DbAdoption> {
  const pick = await requestVerdict(hits, unkeyed, v => (v.kind === 'row' ? 'owned' : 'unowned'), {
    kind: 'owner_readback',
    readback: wire,
  })
  switch (pick.kind) {
    case 'absent':
      return ABSENT
    case 'unkeyed':
      return refused({ reason: 'row_unkeyed' }, pick.table)
    case 'ambiguous':
      return refused({ reason: 'row_ambiguous' }, pick.table)
    case 'hit':
      return pick.hit.verdict
    default:
      return assertNever(pick, 'RequestPick')
  }
}

/** Every request's verdict over ONE lab database (batched: one lookup read, one select read, one identity walk). */
export async function adoptInDatabase(
  plant: DbPlant,
  graph: DbSchemaGraph,
  personas: readonly LabPlantPersona[],
  requests: readonly { readonly owner: LabPlantPersona; readonly plaintext: string }[],
  ownerReadback: OwnerReadbackPort,
  signal: AbortSignal,
): Promise<DbAdoption[]> {
  const markerTables = [...graph.tables].filter(([t]) => markerColumns(graph, t).length > 0)
  // Single-primary-key tables through the key lookups; every other one through its custody key (`-keyed.ts`).
  const tables = markerTables.filter(([table]) => singlePkOf(graph, table) !== null)
  const multiColumn = markerTables.flatMap(([t]) => (singlePkOf(graph, t) === null ? [t] : []))
  const plaintexts = requests.map(r => r.plaintext)
  const exact = await lookupRows(
    (q, s) => plant.lookupKeys(q, s),
    graph,
    tables,
    plaintexts,
    signal,
  )
  const keyed = await lookupMultiColumnKeyRows(plant, graph, multiColumn, plaintexts, signal)
  const unkeyedOf = (i: number): string[] =>
    keyed[i]!.flatMap(h => (h.kind === 'unkeyed' ? [h.table] : []))
  // Rule 2 fallback: only a marker no row of this database holds whole is looked up by containment.
  const unheld = plaintexts.flatMap((_, i) =>
    exact[i]!.length === 0 && keyed[i]!.length === 0 ? [i] : [],
  )
  const contained = await lookupRows(
    (q, s) => plant.lookupContainingKeys(q, s),
    graph,
    tables,
    unheld.map(i => plaintexts[i]!),
    signal,
  )
  const matchOf = (i: number): MarkerMatch => (unheld.includes(i) ? 'embedded_token' : 'whole_cell')
  const keyedRows = (hits: readonly MultiColumnKeyHit[]) =>
    hits.flatMap(h => (h.kind === 'keyed' ? [{ ref: h.ref, keyCol: h.keyCol }] : []))
  const byPk = (refs: readonly DbRowRef[]) =>
    refs.map(ref => ({ ref, keyCol: singlePkOf(graph, ref.table)! }))
  // `keyCol`, the custody key: the single-column primary key, or a multi-column-key row's single-column UNIQUE key.
  const targets = requests.flatMap((_, i) => {
    const at = unheld.indexOf(i)
    const located = at === -1 ? [...byPk(exact[i]!), ...keyedRows(keyed[i]!)] : byPk(contained[at]!)
    return located.map(({ ref, keyCol }) => ({ i, ref, keyCol }))
  })
  const selects = targets.map(({ ref: r, keyCol }) => {
    const t = graph.tables.get(r.table)!
    const columns = [
      ...new Set([...markerColumns(graph, r.table), ...fkColumnsOf(t.foreignKeys)]),
    ] as [string, ...string[]]
    return { table: r.table, key: [[keyCol, r.pk]], columns } as const
  })
  const rows = selects.length === 0 ? [] : await plant.selectRows(selects, signal)
  const resolved =
    targets.length === 0 ? [] : await resolveIdentities(plant, graph, personas, signal)
  const identities = new Map(personas.map((p, i) => [p, resolved[i]!] as const))
  const staged = targets.map(({ i, ref, keyCol: pkCol }, at): Hit<DbAdoption | PendingWalk> => {
    const req = requests[i]!
    const hit = (verdict: DbAdoption | PendingWalk, edges: readonly PlantedFkEdge[] = []) => ({
      ref,
      edges,
      verdict,
    })
    const sel = selects[at]!
    const out = rows[at]
    if (out === undefined || out.kind === 'refused')
      throw new Error(`seed adoption: ${ref.table} select refused`)
    if (out.rows.length !== 1) return hit(refused({ reason: 'row_ambiguous' }, ref.table))
    const cells = new Map(sel.columns.map((c, k) => [c, out.rows[0]![k] ?? null] as const))
    const t = graph.tables.get(ref.table)!
    const match = matchOf(i)
    // One row holding the marker in several columns adopts the first by name (rule 2: the row, not the cell, is owned).
    const [markerCol] = markerColumns(graph, ref.table)
      .filter(c => cellHolds(cells.get(c), req.plaintext, match))
      .sort()
    if (markerCol === undefined) return hit(ABSENT)
    const edges = fkEdgesOf(graph, t, cells)
    const owned = ownership(ref, edges, ownerAnchorsOf(req.owner, identities))
    // Sealed only after the host proved ownership (hop-1 owner FK edges, or every owner-FK walk `owned`).
    const custody = (fkParents: readonly PlantedFkEdge[]): AdoptedRow => {
      const base = { table: ref.table, pkCol, markerCol, pk: ref.pk, fkParents: [...fkParents] }
      return sealPlantedRow(req.plaintext, { ...base, ownerFkWalk: 'owned' })
    }
    switch (owned.kind) {
      case 'refused':
        return hit(refused(owned, ref.table), edges)
      case 'owned':
        return hit({ kind: 'row', row: custody(owned.edges), match }, edges)
      case 'walk': {
        const { unresolvedOutsiders, anchors } = owned
        const starts = walkStartsOf(owned, cells)
        const inputs = starts.map(start => ({ row: ref, start, anchors }))
        const seal = () => custody(owned.edges)
        const pendingWalk = { inputs, seal, table: ref.table, match, unresolvedOutsiders }
        return hit({ kind: 'walk', ...pendingWalk }, edges)
      }
      default:
        return assertNever(owned, 'Ownership')
    }
  })
  const pending = staged.flatMap(s => (s.verdict.kind === 'walk' ? [s.verdict] : []))
  const inputs = pending.flatMap(p => p.inputs)
  const walked = inputs.length === 0 ? [] : await walkOwnership(plant, graph, inputs, signal)
  const walkedOf = (p: PendingWalk): OwnershipWalkOutcome[] =>
    p.inputs.map(i => walked[inputs.indexOf(i)]!)
  const hits = staged.map((s): Hit<DbAdoption> => ({
    ...s,
    verdict: s.verdict.kind === 'walk' ? walkedVerdict(s.verdict, walkedOf(s.verdict)) : s.verdict,
  }))
  const verdicts: DbAdoption[] = []
  for (const [i, { owner, plaintext }] of requests.entries()) {
    const wire = (owned: readonly Hit<DbAdoption>[]) =>
      narrowByOwnerReadback(ownerReadback, { persona: owner.handle, plaintext }, owned, signal)
    verdicts.push(
      await adoptionVerdict(
        hits.filter((_h, at) => targets[at]!.i === i),
        unkeyedOf(i),
        wire,
      ),
    )
  }
  return verdicts
}

/** One unreachable candidate database isolated from adoption (telemetry: never a verdict input beyond absence). */
export interface DatabaseReachabilityWarning {
  readonly databaseId: string
  readonly reason: string
}

/**
 * Sidecar isolation: splits candidate databases into the reachable ones (verified as usual) and the unreachable ones
 * (`unreachable`: database id -> why it was never checked), each skipped with an explicit warning. A skipped database
 * is never read, so no row of it can be adopted; callers keep it as an adoption and absence veto (`settle`).
 */
export function partitionReachableDatabases<T extends { readonly id: string }>(
  databases: readonly T[],
  unreachable: ReadonlyMap<string, string>,
): { readonly reachable: readonly T[]; readonly skipped: readonly DatabaseReachabilityWarning[] } {
  const reachable: T[] = []
  const skipped: DatabaseReachabilityWarning[] = []
  for (const db of databases) {
    const reason = unreachable.get(db.id)
    if (reason === undefined) reachable.push(db)
    else skipped.push({ databaseId: db.id, reason })
  }
  return { reachable, skipped }
}
