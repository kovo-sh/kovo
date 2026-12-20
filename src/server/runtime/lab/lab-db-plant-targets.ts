/**
 * Owned-row targets of the lab-startup DB plant (`layer: runtime`, `lab-db-plant-startup.ts` sibling), decided from the
 * declared FK graph only (never a table or column name):
 *   - wave 1: every table with a declared FK to an anchor's table (a holder's identity row, or a proven exclusive
 *     tenant-root row) gets ONE fresh row owned by and scoped under that anchor;
 *   - wave n+1: every table with a declared FK to a row wave n PLANTED gets ONE fresh row owned by that planted row and
 *     still scoped under the wave's anchor, so FK descendants beyond one hop are planted through the insert's own
 *     closure check (never a pre-existing row). Each table is planted at most once per anchor, so the waves end when
 *     the anchor's declared FK descendants are exhausted; a refused row seeds nothing.
 * Root anchors never plant into (nor below) a table holding an FK to, or being, a holder's identity table: those rows
 * belong to one persona, not to the whole tenant. No anchor ever plants into a persona-attested identity table
 * (`attestedIdentityTables`: a table whose own rows hold a persona's attested login value, e.g. a per-account address
 * table): a blind row there is a second login facet the app's own auth path reads and may fail to parse.
 */
import type {
  DbInsertRequest,
  DbKeyLookup,
  DbPlant,
  DbPlantOutcome,
  DbRowRef,
  DbSchemaGraph,
  DbTableSchema,
} from './db-plant.ts'
import type { PlantedFkEdge } from '../../../domain/persona.ts'
import type { IdentityOutcome } from './lab-db-plant-identity.ts'
import type {
  LabPlantIdentityRefusal,
  LabPlantPersona,
  PlantedRowSummary,
} from './lab-db-plant-startup.ts'

/** The summary fields every attempt of a target carries, planted or refused. */
type PlantedRowBase = Omit<Extract<PlantedRowSummary, { status: 'planted' }>, 'status' | 'pkValue'>

/** The anchor every wave of a target descends from, and the tables its waves never enter. */
interface TargetAnchor {
  readonly row: DbRowRef
  readonly skip: ReadonlySet<string>
  /** Persona-attested identity tables: never a target of any wave (their FK children still are). */
  readonly attested: ReadonlySet<string>
  /** Tables already targeted under this anchor (any wave): each is planted at most once. */
  readonly visited: Set<string>
}

/**
 * One (persona group, table) insert: the summary base, the group that receives its marker, its wave and anchor, and
 * the declared FK edges to the owner row the insert pins it under (containment metadata only, never target credit).
 */
export interface OwnedTarget {
  readonly base: PlantedRowBase
  readonly fkParents: readonly PlantedFkEdge[]
  readonly group: readonly LabPlantPersona[]
  readonly req: DbInsertRequest
  readonly wave: number
  readonly anchor: TargetAnchor
}

/** One insert attempt of a target and its outcome. */
export interface OwnedAttempt {
  readonly target: OwnedTarget
  readonly outcome: DbPlantOutcome
}

const singlePk = (t: DbTableSchema | undefined): string | null =>
  t !== undefined && t.primaryKey.length === 1 ? t.primaryKey[0]! : null

/** Plantable cell of `t`: a text, non-key column; unbounded first, then the longest declared length. */
function plantColumn(t: DbTableSchema): string | null {
  const keys = new Set([...t.primaryKey, ...t.foreignKeys.map(f => f.column)])
  const cols = [...t.columns].filter(([name, c]) => c.valueClass === 'text' && !keys.has(name))
  const rank = (len: number | null): number => (len === null ? Number.POSITIVE_INFINITY : len)
  cols.sort(([, a], [, b]) => rank(b.maxLength) - rank(a.maxLength))
  return cols[0]?.[0] ?? null
}

/**
 * The FK edges of `t` to `owner`'s table: `insertOwned` copies the owner row's referenced value into every one of
 * them, so each names exactly the owner row (by its single primary key). Edges the insert pins through the owner's
 * closure are not attested here and stay out.
 */
function ownerEdges(graph: DbSchemaGraph, t: DbTableSchema, owner: DbRowRef): PlantedFkEdge[] {
  const parentPkCol = singlePk(graph.tables.get(owner.table))
  if (parentPkCol === null) return []
  return t.foreignKeys
    .filter(f => f.refTable === owner.table)
    .map(f => ({ fkCol: f.column, parentTable: owner.table, parentPkCol, parentPk: owner.pk }))
}

/**
 * Every not-yet-visited table with a declared FK to `owner`'s table (and none to, nor being, an anchor `skip` table)
 * that the group's first persona gets a fresh row in, owned by `owner` and scoped under the anchor.
 */
function childTargets(
  graph: DbSchemaGraph,
  group: readonly LabPlantPersona[],
  anchor: TargetAnchor,
  owner: DbRowRef,
  wave: number,
): OwnedTarget[] {
  const first = group[0]!
  const targets: OwnedTarget[] = []
  for (const [table, t] of [...graph.tables].sort(([a], [b]) => a.localeCompare(b))) {
    const pkCol = singlePk(t)
    const col = plantColumn(t)
    if (table === anchor.row.table || anchor.visited.has(table) || anchor.skip.has(table)) continue
    if (anchor.attested.has(table)) continue
    if (pkCol === null || col === null) continue
    if (!t.foreignKeys.some(f => f.refTable === owner.table)) continue
    if (t.foreignKeys.some(f => anchor.skip.has(f.refTable))) continue
    anchor.visited.add(table)
    const base = { table, pkCol, col, ownerPersona: first.handle, ownerTenant: first.tenant }
    const scope = { kind: 'cross_tenant', tenantRoot: anchor.row } as const
    const fkParents = ownerEdges(graph, t, owner)
    targets.push({
      base,
      fkParents,
      group,
      wave,
      anchor,
      req: { table, column: col, owner, scope },
    })
  }
  return targets
}

/**
 * Wave-1 targets of every resolved identity: one per holder (personas of one declared tenant sharing an identity row
 * plant it once; a row shared across tenants or by tenant-less personas refuses every holder `identity_shared`
 * (`cross_tenant_holder_shared`, naming the row's table), pushed
 * onto `identityRefusals`), then one per proven tenant-root row for every admitted persona of that root.
 */
export function anchorTargets(
  graph: DbSchemaGraph,
  identities: ReadonlyMap<LabPlantPersona, Extract<IdentityOutcome, { kind: 'row' }>>,
  identityRefusals: LabPlantIdentityRefusal[],
  attested: ReadonlySet<string>,
): OwnedTarget[] {
  const holders = new Map<string, { identity: DbRowRef; personas: LabPlantPersona[] }>()
  for (const [persona, { row: identity }] of identities) {
    const key = JSON.stringify([identity.table, identity.pk])
    const group = holders.get(key) ?? { identity, personas: [] }
    group.personas.push(persona)
    holders.set(key, group)
  }
  const targets: OwnedTarget[] = []
  const rooted = new Map<string, { root: DbRowRef; personas: LabPlantPersona[] }>()
  for (const { identity, personas: group } of holders.values()) {
    const tenant = group[0]!.tenant
    if (group.length > 1 && (tenant === null || group.some(p => p.tenant !== tenant))) {
      const shared = { kind: 'cross_tenant_holder_shared', table: identity.table } as const
      for (const p of group)
        identityRefusals.push({ persona: p.handle, reason: 'identity_shared', shared })
      continue
    }
    const anchor = { row: identity, skip: new Set<string>(), attested, visited: new Set<string>() }
    targets.push(...childTargets(graph, group, anchor, identity, 1))
    for (const p of group)
      for (const root of identities.get(p)!.tenantRoots) {
        const key = JSON.stringify([root.table, root.pk])
        const members = rooted.get(key) ?? { root, personas: [] }
        members.personas.push(p)
        rooted.set(key, members)
      }
  }
  for (const { root, personas: group } of rooted.values()) {
    const skip = new Set(group.map(p => identities.get(p)!.row.table))
    const anchor = { row: root, skip, attested, visited: new Set<string>() }
    targets.push(...childTargets(graph, group, anchor, root, 1))
  }
  return targets
}

/**
 * Plant `wave1` and every later wave: each wave is ONE batched `insertOwned` call, and each planted row seeds the next
 * wave's targets under the same anchor. Attempts come back in wave order, each wave in target order.
 */
export async function plantOwnedWaves(
  plant: DbPlant,
  graph: DbSchemaGraph,
  wave1: readonly OwnedTarget[],
  signal: AbortSignal,
): Promise<OwnedAttempt[]> {
  const attempts: OwnedAttempt[] = []
  let wave = wave1
  while (wave.length > 0) {
    const outcomes = await plant.insertOwned(
      wave.map(t => t.req),
      signal,
    )
    const next: OwnedTarget[] = []
    for (const [at, target] of wave.entries()) {
      const outcome = outcomes[at]
      if (outcome === undefined)
        throw new Error(`lab db plant: ${target.req.table} owned insert has no outcome`)
      attempts.push({ target, outcome })
      if (outcome.kind !== 'planted') continue
      const owner = { table: outcome.canary.cell.table, pk: outcome.canary.cell.pk }
      next.push(...childTargets(graph, target.group, target.anchor, owner, target.wave + 1))
    }
    wave = next
  }
  return attempts
}

/**
 * Every table a target wave under an anchor in `anchorTables` could ever enter: a single-primary-key table with a
 * plantable cell and a declared FK to an anchor's table or to another such table (FK-reachable). A superset of every
 * `childTargets` pick (skip / visited / attested pruning only removes tables), from the declared schema alone.
 */
export function plantableTables(
  graph: DbSchemaGraph,
  anchorTables: ReadonlySet<string>,
): Set<string> {
  const plantable = [...graph.tables].filter(
    ([, t]) => singlePk(t) !== null && plantColumn(t) !== null && t.foreignKeys.length > 0,
  )
  const reached = new Set<string>()
  const owners = new Set(anchorTables)
  for (let grew = true; grew;) {
    grew = false
    for (const [table, t] of plantable)
      if (!reached.has(table) && t.foreignKeys.some(f => owners.has(f.refTable))) {
        reached.add(table)
        owners.add(table)
        grew = true
      }
  }
  return reached
}

/**
 * Persona-attested identity tables among `candidates` (`plantableTables`: tables outside it are never a target, so
 * their attestation cannot change a plant): every candidate one of whose rows holds a persona's attested identity value
 * (login email, verified principal id; never the operator-chosen handle) as the whole, binary-exact value of a text
 * cell. ONE lookup per candidate table carries every value (one table scan each), all in ONE batched read. Schema- and
 * sample-only (never a table or column name): such a row is the persona's own login / auth state, so a blind plant row
 * beside it is a facet the app's auth path may choke on.
 */
export async function attestedIdentityTables(
  plant: DbPlant,
  graph: DbSchemaGraph,
  personas: readonly LabPlantPersona[],
  candidates: ReadonlySet<string>,
  signal: AbortSignal,
): Promise<Set<string>> {
  const [first, ...rest] = new Set(
    personas.flatMap(p =>
      p.identities.flatMap(v =>
        typeof v === 'string' && v.trim().length > 0 && v.trim() !== p.handle.trim()
          ? [v.trim()]
          : [],
      ),
    ),
  )
  if (first === undefined) return new Set()
  const values: DbKeyLookup['values'] = [first, ...rest]
  const reqs: DbKeyLookup[] = []
  for (const table of [...candidates].sort()) {
    const t = graph.tables.get(table)
    const pk = singlePk(t)
    if (t === undefined || pk === null) continue
    const columns = [...t.columns]
      .filter(([n, c]) => n !== pk && c.valueClass === 'text')
      .map(([n]) => n)
    if (columns.length > 0) reqs.push({ table, columns, values })
  }
  const found = reqs.length === 0 ? [] : await plant.lookupKeys(reqs, signal)
  const tables = new Set<string>()
  for (const [at, req] of reqs.entries()) {
    const outcome = found[at]
    if (outcome === undefined || outcome.kind === 'refused')
      throw new Error(`lab db plant: ${req.table} attested-identity lookup refused`)
    if (outcome.keys.length > 0) tables.add(req.table)
  }
  return tables
}
