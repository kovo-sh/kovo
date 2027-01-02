/**
 * The host canary locate of the lab databases (`layer: runtime`), split out of `db-row-snapshot.ts`: which ONE row holds
 * each host canary, across every reachable database. Each database is read by {@link canaryHitsIn} over a view
 * {@link locateDbCanaries} opened (`DbPlant.readSnapshot`): the containment scan, the matched rows' cells and every live custody walk of a
 * contested row ride ONE read-only transaction, so a concurrent write is seen by all of them or by none.
 * {@link settleCanaryLocations} then judges the databases' hits together, reading nothing.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { DbPlant, DbRowMatch, DbRowRef, DbSchemaGraph } from './db-plant.ts'
import { fkColumnsOf, singlePkOf } from './db-plant-reads.ts'
import type {
  CanaryCellPolicy,
  CanaryLocation,
  DbCanary,
  DbSnapshotOwnershipContext,
} from './db-row-snapshot.ts'
import {
  anchoredCustodyOf,
  fkEdgesOf,
  requestVerdict,
  resolveLiveRowOwnership,
  standingOf,
  type Hit,
  type HitStanding,
  type LiveOwnershipResolution,
  type RequestPick,
} from './lab-db-row-ownership.ts'
import { markerColumns } from './lab-db-seed-adoption-keyed.ts'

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
 * prefix (`raw_token` hex, `bounded_text` base64url), the hex draw between a `json_string` canary's own JSON quotes, an
 * `email` canary's hex local part, a bare `slug` hex draw, or a `<tag>_<hex>` marker's hex tail after its last `_`
 * (prefixed or not); `null` when none is a whole draw (the kernel re-judges it, `uniformCanaryBits`). Only a prefixed
 * body may be base64url: an unprefixed plaintext is never read as one draw.
 */
export function canaryTokenOf(plaintext: string): string | null {
  const tail = plaintext.slice(plaintext.lastIndexOf('_') + 1)
  if (plaintext.startsWith(CANARY_TOKEN_PREFIX)) {
    // The hex tail first: `<tag>_<hex>` spells a base64url run too, which would swallow the tag into the draw.
    if (isHexDraw(tail)) return tail
    const body = plaintext.slice(CANARY_TOKEN_PREFIX.length)
    return isHostDraw(body) ? body : null
  }
  if (plaintext.startsWith(`"${CANARY_TOKEN_PREFIX}`) && plaintext.endsWith('"')) {
    const body = plaintext.slice(CANARY_TOKEN_PREFIX.length + 1, -1)
    return isHexDraw(body) ? body : null
  }
  const at = plaintext.lastIndexOf('@')
  const body = at > 0 ? plaintext.slice(0, at) : plaintext
  if (isHexDraw(body)) return body
  return at < 0 && isHexDraw(tail) ? tail : null
}

/** One located row's verdict for the canary's owner: its live standing (only `owned` narrows) and its holding cells. */
type CanaryHitVerdict = { readonly standing: HitStanding; readonly cellsHolding: number }

/** One single-key row a batched containment scan matched: its FK edges, marker cells and the tokens they hold. */
interface ScannedRow {
  readonly ref: DbRowRef
  readonly edges: Hit<CanaryHitVerdict>['edges']
  /** Its read cells (marker and declared FK columns): the live custody walk's start. */
  readonly cells: ReadonlyMap<string, string | null>
  readonly markers: readonly (string | null)[]
  /**
   * The scanned tokens its marker cells hold (`null`: the engine matched the row yet no token reads back in its cells,
   * so it is attributed to EVERY token: never dropped from a canary's located set).
   */
  readonly holds: ReadonlySet<string> | null
}

/**
 * One database's batched scan over every round token (`resolution`: resolved only when some token has >= 2 located rows
 * here, the one case `requestVerdict` reads a standing; a token's single row is its own verdict without the owner plane).
 */
interface PlantScan {
  readonly rows: readonly ScannedRow[]
  /** Per scanned token (by index), the table of each composite-key row holding it (never keyed, so never the one row). */
  readonly unkeyed: readonly (readonly string[])[]
  readonly resolution: LiveOwnershipResolution | null
}

/** The `tokens` some cell of `cells` holds (`null`: none reads back, so the matched row counts for EVERY token). */
function heldTokens(
  tokens: readonly string[],
  cells: readonly (string | null)[],
): ReadonlySet<string> | null {
  const held = tokens.filter(token => cells.some(v => (v ?? '').includes(token)))
  return held.length === 0 ? null : new Set(held)
}

/**
 * Per token (by index), the table of each row of `tables` (none with a single-column primary key) holding it anywhere in
 * a marker cell, in ONE batched read. A token is the bare draw while a cell usually stores the whole plaintext around it
 * (`kovo_tc_<draw>`, `<draw>@<domain>`), so these rows are matched by containment, as single-key tables' rows are.
 */
async function unkeyedTablesOf(
  plant: DbPlant,
  graph: DbSchemaGraph,
  tables: readonly string[],
  tokens: readonly [string, ...string[]],
  signal: AbortSignal,
): Promise<string[][]> {
  const reqs = tables.flatMap((table): DbRowMatch[] => {
    const [first, ...rest] = markerColumns(graph, table)
    if (first === undefined) return []
    const columns: [string, ...string[]] = [first, ...rest]
    return [{ table, match: 'contains', within: columns, values: tokens, columns }]
  })
  const outs = reqs.length === 0 ? [] : await plant.selectMatching(reqs, signal)
  const holders = reqs.flatMap(({ table }, i) => {
    const out = outs[i]
    if (out === undefined || out.kind === 'refused')
      throw new Error(`canary locate: ${table} refused`)
    return out.rows.map(cells => ({ table, holds: heldTokens(tokens, cells) }))
  })
  return tokens.map(token =>
    holders.flatMap(h => (h.holds === null || h.holds.has(token) ? [h.table] : [])),
  )
}

/**
 * Every row of one database holding any of `tokens` (containment over every table), in ONE batched single-key read plus
 * ONE batched composite-key read for all tokens; every matched row is read in ONE batched
 * select. The live owner plane is resolved once, and only when some token has >= 2 located rows in this database
 * (`knownGraph`: the catalog the binding already introspected, reused instead of a fresh introspection).
 */
async function scanPlant(
  plant: DbPlant,
  tokens: readonly [string, ...string[]],
  ownershipContext: DbSnapshotOwnershipContext,
  signal: AbortSignal,
  knownGraph: DbSchemaGraph | undefined,
): Promise<PlantScan> {
  const graph = knownGraph ?? (await plant.introspect(signal))
  const tables = [...graph.tables.keys()].filter(t => markerColumns(graph, t).length > 0)
  const single = tables.filter(t => singlePkOf(graph, t) !== null)
  const multi = tables.filter(t => singlePkOf(graph, t) === null)
  const [found, unkeyed] = await Promise.all([
    single.length === 0
      ? []
      : plant.lookupContainingKeys(
          single.map(table => ({ table, columns: markerColumns(graph, table), values: tokens })),
          signal,
        ),
    unkeyedTablesOf(plant, graph, multi, tokens, signal),
  ])
  const refs: DbRowRef[] = single.flatMap((table, i) => {
    const o = found[i]
    if (o === undefined || o.kind === 'refused') throw new Error(`canary locate: ${table} refused`)
    return o.keys.map(pk => ({ table, pk }))
  })
  if (refs.length === 0) return { rows: [], unkeyed, resolution: null }
  const specs = refs.map(ref => {
    const t = graph.tables.get(ref.table)!
    const markers = markerColumns(graph, ref.table)
    const [first, ...rest] = [...new Set([...markers, ...fkColumnsOf(t.foreignKeys)])]
    if (first === undefined) throw new Error(`canary locate: ${ref.table} has no marker column`)
    const columns: [string, ...string[]] = [first, ...rest]
    const key = [[singlePkOf(graph, ref.table)!, ref.pk]] as const
    return { ref, t, markers, columns, key }
  })
  const outs = await plant.selectRows(
    specs.map(s => ({
      table: s.ref.table,
      key: s.key,
      columns: s.columns,
    })),
    signal,
  )
  const rows = specs.map((s, i): ScannedRow => {
    const out = outs[i]
    if (out === undefined || out.kind === 'refused' || out.rows.length !== 1)
      throw new Error(`canary locate: ${s.ref.table} row unreadable`)
    const cells = new Map(s.columns.map((c, k) => [c, out.rows[0]![k] ?? null] as const))
    const markers = s.markers.map(c => cells.get(c) ?? null)
    return {
      ref: s.ref,
      edges: fkEdgesOf(graph, s.t, cells),
      cells,
      markers,
      holds: heldTokens(tokens, markers),
    }
  })
  const located = (token: string, at: number): number =>
    rows.filter(r => r.holds === null || r.holds.has(token)).length + (unkeyed[at]?.length ?? 0)
  const contested = tokens.some(
    (token, at) =>
      rows.some(r => r.holds === null || r.holds.has(token)) && located(token, at) >= 2,
  )
  const resolution = contested
    ? await resolveLiveRowOwnership(plant, ownershipContext.personas, signal, graph)
    : null
  return { rows, unkeyed, resolution }
}

/** One canary's located rows in one database, and the table of each composite-key row holding it there. */
interface CanaryHits {
  readonly hits: readonly Hit<CanaryHitVerdict>[]
  readonly unkeyed: readonly string[]
}

/**
 * One database's located rows holding the token scanned at `at`. When the token has >= 2 located rows here, each row is
 * judged for `canary`'s owner by the ONE live custody walk (`anchoredCustodyOf`: hop 1, then every multi-hop walk, a
 * table declaring no FK in or out a `no_owner_fk` copy); a lone row is its own verdict and is not walked.
 */
async function hitsIn(
  plant: DbPlant,
  scan: PlantScan,
  canary: DbCanary,
  token: string,
  at: number,
  signal: AbortSignal,
): Promise<CanaryHits> {
  const unkeyed = scan.unkeyed[at] ?? []
  const rows = scan.rows.filter(r => r.holds === null || r.holds.has(token))
  const resolution = scan.resolution
  const contested = rows.length + unkeyed.length >= 2
  const anchors = resolution?.anchorsOf.get(canary.owner)
  const hits: Hit<CanaryHitVerdict>[] = []
  for (const r of rows) {
    const cellsHolding = r.markers.filter(v => (v ?? '').includes(token)).length
    // No owner plane (`scanPlant` resolves it whenever a token is contested here) leaves a row `unowned`: fail closed.
    const standing: HitStanding =
      !contested || resolution === null
        ? 'unowned'
        : await anchoredCustodyOf(plant, resolution.graph, r.ref, anchors, r.cells, signal).then(
            c => (c.kind === 'owned' ? 'owned' : standingOf(c.owner)),
          )
    hits.push({ ref: r.ref, edges: r.edges, verdict: { standing, cellsHolding } })
  }
  return { hits, unkeyed }
}

/** A pick in database `plantIndex` as a location: a hit names its row only when its cells hold the canary as `cells` admits. */
function locationOf(
  pick: RequestPick<CanaryHitVerdict>,
  cells: CanaryCellPolicy,
  plantIndex: number,
): CanaryLocation {
  switch (pick.kind) {
    case 'hit': {
      const held = pick.hit.verdict.cellsHolding
      return held === 1 || (cells === 'any_in_one_row' && held > 1)
        ? { kind: 'row', table: pick.hit.ref.table, pk: pick.hit.ref.pk, plantIndex }
        : { kind: 'refused', reason: 'row_ambiguous', cause: 'multiple_cells' }
    }
    case 'absent':
      return { kind: 'refused', reason: 'row_absent' }
    case 'unkeyed':
      return { kind: 'refused', reason: 'row_unkeyed' }
    case 'ambiguous':
      return { kind: 'refused', reason: 'row_ambiguous', cause: pick.cause }
    default:
      return assertNever(pick, 'RequestPick')
  }
}

/**
 * One database's hits of every canary (aligned with `canaries`; a plaintext holding no kernel token has none), read
 * through `view` alone: ONE scan for all tokens (`scanPlant`), then each contested row's custody walk. `knownGraph`: the
 * catalog the caller already introspected on that plant. Throws on a read failure.
 */
async function canaryHitsIn(
  view: DbPlant,
  canaries: readonly DbCanary[],
  ownershipContext: DbSnapshotOwnershipContext,
  signal: AbortSignal,
  knownGraph: DbSchemaGraph | undefined,
): Promise<readonly CanaryHits[]> {
  const tokenOf = canaries.map(c => canaryTokenOf(c.plaintext))
  const tokens = [...new Set(tokenOf.flatMap(t => (t === null ? [] : [t])))]
  const [first, ...rest] = tokens
  if (first === undefined) return canaries.map(() => ({ hits: [], unkeyed: [] }))
  const scan = await scanPlant(view, [first, ...rest], ownershipContext, signal, knownGraph)
  const out: CanaryHits[] = []
  for (const [c, canary] of canaries.entries()) {
    const token = tokenOf[c] ?? null
    out.push(
      token === null
        ? { hits: [], unkeyed: [] }
        : await hitsIn(view, scan, canary, token, tokens.indexOf(token), signal),
    )
  }
  return out
}

/**
 * Each canary's ONE row over every database's {@link canaryHitsIn} (`plantIndex`: the index into `byPlant`): the row
 * holding its kernel token (in the cells `cells` admits), DB-wide unique, or the FK-dominant root of an all-owned set
 * (`requestVerdict`: a foreign copy refuses `row_ambiguous` with its typed `AmbiguousCause`; a `no_owner_fk` copy beside
 * an owned row stays refused as `owned_plus_no_fk_copy`, CE-12). Rows in several databases are ambiguous
 * (`multiple_databases`). A plaintext with no kernel token was never searched for: `canary_untokened`, never
 * `row_absent`. `cells` (`CanaryCellPolicy`) names how many of the one row's cells may hold it. Reads no
 * database.
 */
async function settleCanaryLocations(
  canaries: readonly DbCanary[],
  byPlant: readonly (readonly CanaryHits[])[],
  cells: CanaryCellPolicy,
): Promise<CanaryLocation[]> {
  const out: CanaryLocation[] = []
  for (const [c, { plaintext }] of canaries.entries()) {
    if (canaryTokenOf(plaintext) === null) {
      out.push({ kind: 'refused', reason: 'canary_untokened' })
      continue
    }
    const [db, ...more] = byPlant.flatMap((found, plantIndex) => {
      const { hits, unkeyed } = found[c]!
      return hits.length + unkeyed.length > 0 ? [{ hits, unkeyed, plantIndex }] : []
    })
    if (db === undefined) {
      out.push({ kind: 'refused', reason: 'row_absent' })
      continue
    }
    if (more.length > 0) {
      out.push({ kind: 'refused', reason: 'row_ambiguous', cause: 'multiple_databases' })
      continue
    }
    const pick = await requestVerdict(db.hits, db.unkeyed, v => v.standing, {
      kind: 'fk_dominance_only',
    })
    out.push(locationOf(pick, cells, db.plantIndex))
  }
  return out
}

/**
 * Locate each canary's ONE row across every reachable database under FK dominance only: each database is scanned once
 * for ALL tokens (in parallel, each inside its own snapshot transaction), so every token is searched across every text /
 * JSON column of every table. `knownGraphs` (aligned with `plants`) are catalogs the caller already introspected on those
 * plants. No canary holding a kernel token: no database is read. Throws on a read failure (the port refuses).
 */
export async function locateDbCanaries(
  plants: readonly DbPlant[],
  canaries: readonly DbCanary[],
  ownershipContext: DbSnapshotOwnershipContext,
  signal: AbortSignal,
  cells: CanaryCellPolicy,
  knownGraphs?: readonly (DbSchemaGraph | undefined)[],
): Promise<CanaryLocation[]> {
  const scanned = canaries.some(c => canaryTokenOf(c.plaintext) !== null) ? plants : []
  const byPlant = await Promise.all(
    scanned.map((plant, i) =>
      plant.readSnapshot(signal, view =>
        canaryHitsIn(view, canaries, ownershipContext, signal, knownGraphs?.[i]),
      ),
    ),
  )
  return settleCanaryLocations(canaries, byPlant, cells)
}
