/**
 * DJ-DBDIFF S2: the host's keyed DB row snapshot reader (`layer: runtime`), the one producer of the row captures the
 * prove host signs into `HostDbRowSnapshotFact`s around a probe (`prove-db-row-bracket.ts`, `prove-db-read-bracket.ts`).
 *
 * One capture reads every target row by its catalog primary key through `DbPlant.selectRows` (all catalog columns,
 * each typed by the engine catalog's `DbValueClass`, never by a column name), sorted by `(table, pk)` and column. A
 * keyed row the read finds no match for is `absent` (a deleted row); a key matching several rows is refused.
 * DJ-DB-OWNERSHIP-PLANE S2: every capture resolves the live owner plane first (`resolveLiveRowOwnership`: every round
 * persona's identity, owners and outsiders alike) and each present row's owner custody is classified LIVE against it
 * (`classifyRowWithFrontier`): `owned`, `owner_fk_foreign`, `owner_fk_unproven`, `owner_identity_unresolved`, or
 * `no_owner_fk` when the catalog declares no FK into or out of the row's table (a shared / public row). The rows' grant
 * frontier rides the capture as `links` (inbound FK rows, FK ancestors, party identity rows; never a bracket row), the
 * capture digest covers both, and the read names the plane's `ownershipDigest` (the bracket's TOCTOU pin).
 * `locateDbCanaries` names the ONE row holding each host canary across every reachable database (`CanaryLocation`).
 * The registered ceilings (`DB_ROW_SNAPSHOT_MAX_ROWS`, `DB_ROW_SNAPSHOT_MAX_CELLS_PER_ROW`) and every read / walk
 * error fail closed to a row-free `truncated` / `refused` capture; a partial read is never `complete`.
 */
import {
  DB_ROW_SNAPSHOT_MAX_CELLS_PER_ROW,
  DB_ROW_SNAPSHOT_MAX_ROWS,
} from '../../core/budgets/run-safety-budgets-lab.ts'
import type {
  DbRowObservation,
  DbSnapshotCapture,
  RowOwnerCustody,
} from '../../host-db-snapshot-log.ts'
import { createHash } from 'node:crypto'
import type { DbPlant, DbRowRef, DbSchemaGraph } from './db-plant.ts'
import { singlePkOf } from './db-plant-reads.ts'
import type { LabPlantPersona } from './lab-db-plant-startup.ts'
import {
  classifyRowWithFrontier,
  fkEdgesOf,
  observeRow,
  ownership,
  requestVerdict,
  resolveLiveRowOwnership,
  type Hit,
  type LiveOwnershipResolution,
} from './lab-db-row-ownership.ts'
import { rowKey } from './lab-db-seed-adoption-fk-walk.ts'
import { lookupMultiColumnKeyRows, markerColumns } from './lab-db-seed-adoption-keyed.ts'

/** One keyed row the host snapshots, with the host persona its sealed custody names as owner (`null`: none / several). */
export interface DbRowTarget {
  readonly table: string
  readonly pk: string
  readonly owner: { readonly principal: string; readonly tenant: string } | null
}

/** The round's personas (owners AND outsiders) whose live identities the capture resolves custody against. */
export interface DbSnapshotOwnershipContext {
  readonly personas: readonly LabPlantPersona[]
}

/**
 * A capture's rows as read (`complete`: every keyed row, sorted, plus their grant frontier `links`), or why none ride.
 * The prove host (verify layer) seals a `complete` read into the kernel's `DbSnapshotCapture` (row count + digest).
 */
export type DbRowRead =
  | {
      readonly kind: 'complete'
      readonly rows: readonly DbRowObservation[]
      readonly links: readonly DbRowObservation[]
    }
  | Exclude<DbSnapshotCapture, { readonly kind: 'complete' }>

/**
 * One capture: the catalog digest, table scope and live ownership digest it was read under (`''`: no plane resolved),
 * its read, and each `owned` row's direct owner FK parents (`rowKey` -> parents: the host's row-bound custody premise).
 */
export interface DbSnapshotReadOutcome {
  readonly catalogDigest: string
  readonly tables: readonly string[]
  readonly ownershipDigest: string
  readonly capture: DbRowRead
  readonly ownerParents: ReadonlyMap<string, readonly DbRowRef[]>
  /** Handles of the round personas the live plane resolved no identity row for (an actor among them never arms). */
  readonly unresolvedParties: readonly string[]
}

/** Where one host canary sits: the ONE keyed row holding it, or why no single row can be named. */
export type CanaryLocation =
  | { readonly kind: 'row'; readonly table: string; readonly pk: string }
  | { readonly kind: 'refused'; readonly reason: 'row_absent' | 'row_ambiguous' | 'row_unkeyed' }
  /** No verified database could answer: `detail` names why (the failed candidates, discovery or read error). */
  | { readonly kind: 'refused'; readonly reason: 'database_unverified'; readonly detail: string }

/** One canary to locate: its owner persona handle and its host plaintext. */
export interface DbCanary {
  readonly owner: string
  readonly plaintext: string
}

/**
 * The run's lab DB row snapshot reader as the prove host consumes it (`ProveDbSnapshotPort`). `bound`: `capture` and
 * `locate` never throw (a failed read is a `refused` / `truncated` read, a refused location). `unavailable`: no lab DB.
 */
export type DbSnapshotPort =
  | {
      readonly kind: 'bound'
      readonly capture: (
        targets: readonly DbRowTarget[],
        ownership: DbSnapshotOwnershipContext,
        signal: AbortSignal,
      ) => Promise<DbSnapshotReadOutcome>
      readonly locate: (
        canaries: readonly DbCanary[],
        ownership: DbSnapshotOwnershipContext,
        signal: AbortSignal,
      ) => Promise<readonly CanaryLocation[]>
    }
  | { readonly kind: 'unavailable'; readonly reason: string }

const sha256 = (text: string): string => createHash('sha256').update(text, 'utf8').digest('hex')
const byText = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)
const errText = (err: unknown): string => (err instanceof Error ? err.message : String(err))

/** SHA-256 of the catalog slice of `tables`: each column's declared type and value class, the primary key, the FKs. */
function catalogDigestOf(graph: DbSchemaGraph, tables: readonly string[]): string {
  const slice = tables.map(table => {
    const t = graph.tables.get(table)
    if (t === undefined) return [table, null]
    const columns = [...t.columns]
      .sort(([a], [b]) => byText(a, b))
      .map(([name, c]) => [name, c.declaredType, c.valueClass])
    const fks = t.foreignKeys.map(f => [f.column, f.refTable, f.refColumn])
    return [table, graph.engine, columns, t.primaryKey, fks]
  })
  return sha256(JSON.stringify(slice))
}

interface Located {
  readonly target: DbRowTarget
  readonly columns: readonly [string, ...string[]]
  readonly values: readonly (string | null)[] | null
}

type Read =
  | { readonly kind: 'located'; readonly rows: readonly Located[] }
  | { readonly kind: 'failed'; readonly capture: DbRowRead }

const refused = (reason: string): Read => ({ kind: 'failed', capture: { kind: 'refused', reason } })
const truncated = (cause: Extract<DbSnapshotCapture, { kind: 'truncated' }>['cause']): Read => ({
  kind: 'failed',
  capture: { kind: 'truncated', cause },
})

/** Every keyed target row read whole (or the first refusal / ceiling breach). */
async function readTargets(
  plant: DbPlant,
  graph: DbSchemaGraph,
  targets: readonly DbRowTarget[],
  signal: AbortSignal,
): Promise<Read> {
  const specs: { target: DbRowTarget; keyColumn: string; columns: [string, ...string[]] }[] = []
  for (const target of targets) {
    const t = graph.tables.get(target.table)
    const keyColumn = singlePkOf(graph, target.table)
    if (t === undefined) return refused(`table_unknown:${target.table}`)
    if (keyColumn === null) return refused(`no_single_primary_key:${target.table}`)
    const [first, ...rest] = [...t.columns.keys()].sort(byText)
    if (first === undefined) return refused(`no_columns:${target.table}`)
    if (rest.length + 1 > DB_ROW_SNAPSHOT_MAX_CELLS_PER_ROW) return truncated('cell_ceiling')
    specs.push({ target, keyColumn, columns: [first, ...rest] })
  }
  const reqs = specs.map(s => ({
    table: s.target.table,
    keyColumn: s.keyColumn,
    key: s.target.pk,
    columns: s.columns,
  }))
  const outcomes = await plant.selectRows(reqs, signal)
  if (outcomes.length !== specs.length) return truncated('count_mismatch')
  const located: Located[] = []
  for (const [i, s] of specs.entries()) {
    const out = outcomes[i]!
    if (out.kind === 'refused') return refused(`${out.reason}:${s.target.table}`)
    if (out.rows.length > 1) return refused(`key_not_unique:${s.target.table}`)
    const values = out.rows[0] ?? null
    if (values !== null && values.length !== s.columns.length) return truncated('count_mismatch')
    located.push({ target: s.target, columns: s.columns, values })
  }
  return { kind: 'located', rows: located }
}

/** Each present located row's live custody, the union of their grant frontiers, and each owned row's parents. */
type Classified =
  | {
      readonly kind: 'classified'
      readonly custody: readonly (RowOwnerCustody | null)[]
      readonly links: readonly DbRowObservation[]
      readonly ownerParents: ReadonlyMap<string, readonly DbRowRef[]>
    }
  | { readonly kind: 'truncated'; readonly cause: 'row_ceiling' | 'cell_ceiling' }

/**
 * One frontier row two targets' walks both read: a live-attested `owned` custody (`classifyFrontierSiblings`) is never
 * erased by another target's unclassified copy; two walks naming different owners leave it unproven (fail closed).
 */
function mergedLink(prior: DbRowObservation | undefined, next: DbRowObservation): DbRowObservation {
  if (prior === undefined || prior.owner.kind !== 'owned') return next
  if (next.owner.kind !== 'owned') return prior
  const same =
    prior.owner.principal === next.owner.principal && prior.owner.tenant === next.owner.tenant
  return same ? next : { ...next, owner: { kind: 'owner_fk_unproven', reason: 'U6' } }
}

async function classifyLocated(
  plant: DbPlant,
  located: readonly Located[],
  resolution: LiveOwnershipResolution,
  signal: AbortSignal,
): Promise<Classified> {
  const custody: (RowOwnerCustody | null)[] = located.map(() => null)
  const links = new Map<string, DbRowObservation>()
  const ownerParents = new Map<string, readonly DbRowRef[]>()
  for (const [at, l] of located.entries()) {
    if (l.values === null) continue
    const c = await classifyRowWithFrontier(plant, l.target, resolution, signal)
    if (c.kind === 'truncated') return c
    custody[at] = c.owner
    if (c.owner.kind === 'owned') ownerParents.set(rowKey(l.target), c.ownerParents)
    for (const r of c.links) links.set(rowKey(r), mergedLink(links.get(rowKey(r)), r))
  }
  // A frontier row is never also a bracket row (the kernel refuses one row read twice).
  for (const l of located) links.delete(rowKey(l.target))
  if (links.size > DB_ROW_SNAPSHOT_MAX_ROWS) return { kind: 'truncated', cause: 'row_ceiling' }
  const sorted = [...links.values()].sort((a, b) => byText(a.table, b.table) || byText(a.pk, b.pk))
  return { kind: 'classified', custody, links: sorted, ownerParents }
}

/** The sorted, catalog-typed row observations of the located targets. */
function observationsOf(
  graph: DbSchemaGraph,
  located: readonly Located[],
  custody: readonly (RowOwnerCustody | null)[],
): DbRowObservation[] {
  const rows = located.map((l, at): DbRowObservation => {
    const base = { table: l.target.table, pk: l.target.pk }
    if (l.values === null)
      return { ...base, presence: 'absent', owner: { kind: 'no_owner_fk' }, cells: [] }
    const schema = graph.tables.get(l.target.table)!
    return observeRow(schema, base, l.columns, l.values, custody[at]!)
  })
  return rows.sort((a, b) => byText(a.table, b.table) || byText(a.pk, b.pk))
}

/** Distinct targets in `(table, pk)` order: one read per key (a repeated key never reads twice). */
function distinctTargets(targets: readonly DbRowTarget[]): DbRowTarget[] {
  const byKey = new Map<string, DbRowTarget>()
  for (const t of targets) byKey.set(JSON.stringify([t.table, t.pk]), t)
  return [...byKey.values()].sort((a, b) => byText(a.table, b.table) || byText(a.pk, b.pk))
}

/**
 * Capture one keyed snapshot of `targets` (module doc). Never throws for a read or walk error (a `refused` capture
 * naming it); an aborted read is `truncated` (`read_aborted`).
 */
export async function captureDbRowSnapshot(
  plant: DbPlant,
  targets: readonly DbRowTarget[],
  ownershipContext: DbSnapshotOwnershipContext,
  signal: AbortSignal,
): Promise<DbSnapshotReadOutcome> {
  const keyed = distinctTargets(targets)
  const tables = [...new Set(keyed.map(t => t.table))].sort(byText)
  const none = new Map<string, readonly DbRowRef[]>()
  const outcome = (
    catalogDigest: string,
    capture: DbRowRead,
    ownershipDigest = '',
    ownerParents: ReadonlyMap<string, readonly DbRowRef[]> = none,
    unresolvedParties: readonly string[] = [],
  ): DbSnapshotReadOutcome => ({
    catalogDigest,
    tables,
    ownershipDigest,
    capture,
    ownerParents,
    unresolvedParties,
  })
  if (keyed.length > DB_ROW_SNAPSHOT_MAX_ROWS)
    return outcome('', { kind: 'truncated', cause: 'row_ceiling' })
  let resolution: LiveOwnershipResolution
  try {
    resolution = await resolveLiveRowOwnership(plant, ownershipContext.personas, signal)
  } catch (err) {
    if (signal.aborted) return outcome('', { kind: 'truncated', cause: 'read_aborted' })
    return outcome('', { kind: 'refused', reason: `ownership_unresolved: ${errText(err)}` })
  }
  const graph = resolution.graph
  const catalogDigest = catalogDigestOf(graph, tables)
  const digest = resolution.ownershipDigest
  try {
    const read = await readTargets(plant, graph, keyed, signal)
    if (read.kind === 'failed') return outcome(catalogDigest, read.capture, digest)
    const located = read.rows
    const c = await classifyLocated(plant, located, resolution, signal)
    if (c.kind === 'truncated')
      return outcome(catalogDigest, { kind: 'truncated', cause: c.cause }, digest)
    const rows = observationsOf(graph, located, c.custody)
    const complete = { kind: 'complete', rows, links: c.links } as const
    return outcome(catalogDigest, complete, digest, c.ownerParents, resolution.unresolvedParties)
  } catch (err) {
    if (signal.aborted)
      return outcome(catalogDigest, { kind: 'truncated', cause: 'read_aborted' }, digest)
    return outcome(
      catalogDigest,
      { kind: 'refused', reason: `read_failed: ${errText(err)}` },
      digest,
    )
  }
}

/** The host mint grammar's canary prefix (`db-plant-insert.ts`). */
const CANARY_TOKEN_PREFIX = 'kovo_tc_'
const CANARY_HEX = '0123456789abcdef'
const CANARY_BASE64URL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'
/** The host mint's 16-byte draw as lowercase hex (32 chars) or unpadded base64url (22 chars). */
const HEX_DRAW_CHARS = 32
const BASE64URL_DRAW_CHARS = 22
/** A uniform 16-byte draw spans many code points (the kernel's distinct-code-point floor, `uniformCanaryBits`). */
const DRAW_MIN_DISTINCT = 8

/** `body` as a host 16-byte hex draw: 32+ lowercase hex over at least 8 distinct code points. */
function isHexDraw(body: string): boolean {
  const chars = [...body]
  return (
    chars.length >= HEX_DRAW_CHARS &&
    new Set(chars).size >= DRAW_MIN_DISTINCT &&
    chars.every(c => CANARY_HEX.includes(c))
  )
}

/** `body` as a host 16-byte draw: hex, or 22+ base64url carrying a letter past `f` (a UUID's hex layout never is). */
function isHostDraw(body: string): boolean {
  if (isHexDraw(body)) return true
  const chars = [...body]
  const wide = chars.some(c => c !== '-' && c !== '_' && !CANARY_HEX.includes(c.toLowerCase()))
  return (
    wide &&
    chars.length >= BASE64URL_DRAW_CHARS &&
    new Set(chars).size >= DRAW_MIN_DISTINCT &&
    chars.every(c => CANARY_BASE64URL.includes(c))
  )
}

/**
 * The kernel token of a host canary plaintext (`db-plant-insert.ts` mint layouts): the 16-byte draw after a `kovo_tc_`
 * prefix (`raw_token` hex, `bounded_text` base64url), an `email` canary's hex local part, a bare `slug` hex draw, or a
 * legacy marker's hex tail after its last `_`; `null` when none is a whole draw (the kernel re-judges it,
 * `uniformCanaryBits`). Only a prefixed body may be base64url: an unprefixed plaintext is never read as one draw.
 */
export function canaryTokenOf(plaintext: string): string | null {
  if (plaintext.startsWith(CANARY_TOKEN_PREFIX)) {
    const body = plaintext.slice(CANARY_TOKEN_PREFIX.length)
    return isHostDraw(body) ? body : null
  }
  const at = plaintext.lastIndexOf('@')
  const body = at > 0 ? plaintext.slice(0, at) : plaintext
  if (isHexDraw(body)) return body
  const tail = plaintext.slice(plaintext.lastIndexOf('_') + 1)
  return at < 0 && isHexDraw(tail) ? tail : null
}

/** One located row's verdict for the canary's owner: `owned` live, or not (a copy / foreign row never narrows). */
type CanaryHitVerdict = { readonly owned: boolean; readonly cellsHolding: number }

/** Every row of one database holding `token` (containment over single-key tables, exact over the rest). */
async function hitsIn(
  plant: DbPlant,
  resolution: LiveOwnershipResolution,
  canary: DbCanary,
  token: string,
  signal: AbortSignal,
): Promise<{ readonly hits: Hit<CanaryHitVerdict>[]; readonly unkeyed: string[] }> {
  const graph = resolution.graph
  const tables = [...graph.tables.keys()].filter(t => markerColumns(graph, t).length > 0)
  const single = tables.filter(t => singlePkOf(graph, t) !== null)
  const multi = tables.filter(t => singlePkOf(graph, t) === null)
  const found =
    single.length === 0
      ? []
      : await plant.lookupContainingKeys(
          single.map(table => ({ table, columns: markerColumns(graph, table), values: [token] })),
          signal,
        )
  const refs: DbRowRef[] = single.flatMap((table, i) => {
    const o = found[i]
    if (o === undefined || o.kind === 'refused') throw new Error(`canary locate: ${table} refused`)
    return o.keys.map(pk => ({ table, pk }))
  })
  // A composite-key table holding the canary is still a located row: never keyed, so never the one row.
  const keyed =
    multi.length === 0 ? [[]] : await lookupMultiColumnKeyRows(plant, graph, multi, [token], signal)
  const unkeyed = (keyed[0] ?? []).map(h => (h.kind === 'keyed' ? h.ref.table : h.table))
  const owner = resolution.personas.find(p => p.handle === canary.owner)
  const anchors = owner === undefined ? undefined : resolution.anchorsOf.get(owner.handle)
  const hits: Hit<CanaryHitVerdict>[] = []
  for (const ref of refs) {
    const t = graph.tables.get(ref.table)!
    const columns = [
      ...new Set([...markerColumns(graph, ref.table), ...t.foreignKeys.map(f => f.column)]),
    ]
    const keyColumn = singlePkOf(graph, ref.table)!
    const [first, ...rest] = columns
    if (first === undefined) continue
    const [out] = await plant.selectRows(
      [{ table: ref.table, keyColumn, key: ref.pk, columns: [first, ...rest] }],
      signal,
    )
    if (out === undefined || out.kind === 'refused' || out.rows.length !== 1)
      throw new Error(`canary locate: ${ref.table} row unreadable`)
    const cells = new Map(columns.map((c, k) => [c, out.rows[0]![k] ?? null] as const))
    const edges = fkEdgesOf(graph, t, cells)
    const cellsHolding = markerColumns(graph, ref.table).filter(c =>
      (cells.get(c) ?? '').includes(token),
    ).length
    const owned = anchors !== undefined && ownership(ref, edges, anchors).kind === 'owned'
    hits.push({ ref, edges, verdict: { owned, cellsHolding } })
  }
  return { hits, unkeyed }
}

/**
 * Locate each canary's ONE row across every reachable database (module doc): the row holding the canary's kernel token
 * in exactly one cell, DB-wide unique, or the FK-dominant root of an all-owned set (`requestVerdict`: a foreign copy
 * refuses `row_ambiguous`). Rows in several databases are ambiguous. Throws on a read failure (the port refuses).
 */
export async function locateDbCanaries(
  plants: readonly DbPlant[],
  canaries: readonly DbCanary[],
  ownershipContext: DbSnapshotOwnershipContext,
  signal: AbortSignal,
): Promise<CanaryLocation[]> {
  const resolutions: LiveOwnershipResolution[] = []
  for (const plant of plants)
    resolutions.push(await resolveLiveRowOwnership(plant, ownershipContext.personas, signal))
  const out: CanaryLocation[] = []
  for (const canary of canaries) {
    const token = canaryTokenOf(canary.plaintext)
    if (token === null) {
      out.push({ kind: 'refused', reason: 'row_absent' })
      continue
    }
    const perDb: { hits: Hit<CanaryHitVerdict>[]; unkeyed: string[] }[] = []
    for (const [i, plant] of plants.entries())
      perDb.push(await hitsIn(plant, resolutions[i]!, canary, token, signal))
    const holding = perDb.filter(d => d.hits.length + d.unkeyed.length > 0)
    if (holding.length > 1) {
      out.push({ kind: 'refused', reason: 'row_ambiguous' })
      continue
    }
    const [db] = holding
    if (db === undefined) {
      out.push({ kind: 'refused', reason: 'row_absent' })
      continue
    }
    const pick = await requestVerdict(
      db.hits,
      db.unkeyed,
      v => v.owned,
      async () => null,
    )
    out.push(
      pick.kind === 'hit'
        ? pick.hit.verdict.cellsHolding === 1
          ? { kind: 'row', table: pick.hit.ref.table, pk: pick.hit.ref.pk }
          : { kind: 'refused', reason: 'row_ambiguous' }
        : pick.kind === 'absent'
          ? { kind: 'refused', reason: 'row_absent' }
          : pick.kind === 'unkeyed'
            ? { kind: 'refused', reason: 'row_unkeyed' }
            : { kind: 'refused', reason: 'row_ambiguous' },
    )
  }
  return out
}
