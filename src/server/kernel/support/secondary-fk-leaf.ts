/**
 * DJ-K2 G1a: the secondary-FK oracle's structural FK legs over the host's verbatim `fkLeafPath`
 * (`prove-secondary-fk-settlement.ts` joins it with `.` into `secondaryFkField`). No key-name vocabulary ever credits:
 * the probe, the victim anchor and the readback bind through the one path the probe itself sent, compared under a
 * syntactic key fold only (case, `_` and `-` dropped: `projectId` = `project_id`). The one vocabulary read is the
 * refuse-only lifecycle veto on crediting readback records ({@link isPendingRow}).
 *   - probe: the decoded probe args carry the victim FK id as a scalar at a key path ending in the whole `fkLeafPath`;
 *   - anchor: the victim anchor's data view carries the FK id as one exact scalar leaf;
 *   - attach: ONE record of the readback holds the FK id at a key path that is a subsequence of `fkLeafPath` ending at
 *     its leaf (`team_id`, `team.id`; the wrapper segments a probe sent, e.g. `team.connect.id`, may drop out, but no
 *     foreign key is admitted: an echo under `rejectedConnect` / `input` never matches) and carries the mutation canary
 *     in its own scalars or nested plain objects. A nested array is a collection of other records and a nested object
 *     holding the FK leaf key is a record of its own: neither lends the record its canary. When the before readback
 *     already holds settled rows of that relation, the record must be their key-shape twin (a pending / proposed row
 *     shaped unlike every settled row is no attach). A key-shape twin cannot tell `status: active` from
 *     `status: pending` (one sibling: the same single differing server-assigned column as a fresh row id), so a
 *     refuse-only value-state veto ({@link isPendingRow}, the legacy `isPendingObj`) also bars a record the app keeps as
 *     pending / requested / proposed / unapproved: it only ever withholds credit, never confirms.
 * The anchor binds the FK id to a victim object by one of two value-shape witnesses (`anchorFkColumns`), never by key
 * vocabulary, and the attacker baseline must hold its own analog (`baselineHoldsAnalog`):
 *   - FK reference: a victim record holds the id under the fkLeafPath leaf key (its own rows reference the
 *     parent through the very field the probe writes);
 *   - own row: the id sits in ONE column of a listing of >= 2 rows that is total and pairwise distinct (a row id, never
 *     a value shared by siblings), and no other column of the listing is a total, pairwise-distinct column of valid
 *     entity ids (two candidate row ids: which one names the row is unknowable);
 *   - owner-attributed record: a record holding the id as its ONLY valid entity id that also holds the victim's
 *     host-attested tenant handle as an exact scalar value (value attribution, never a tenant-marker key name; a lone
 *     row included);
 *   Only a witness on a LISTING row feeds the baseline analog: a single object or envelope is no parent collection
 *   (the R1 item-GET blocker), so parent-collection evidence is structural on both sides, never a route cage;
 *   - analog: the attacker's paired baseline is a LISTING whose rows hold, in one of those columns, a valid id of its
 *     own (only a listing can show the victim's object absent from the attacker's collection: a single-item read of
 *     the attacker's own object proves nothing about it), and none of its values in those columns is one of the
 *     anchor's (an object both tenants list is no cross-tenant parent).
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import { canonicalFormArgs, type ArgKeyPlane } from './form-bracket-path.ts'
import { normStr } from './tenant-identity.ts'

type Rec = Record<string, unknown>
const isSc = (v: unknown): v is string | number => typeof v === 'string' || typeof v === 'number'
const isRec = (v: unknown): v is Rec => !!v && typeof v === 'object' && !Array.isArray(v)

/** The host's FK leaf path: >= 1 syntactic segment (never an `error` / `errors` envelope segment). */
export type FkLeafPath = readonly [string, ...string[]]

// @syntactic-regex: a dotted JSON / form key path (identifier head, <= 6 segments of <= 64 key characters).
const FK_PATH_RE = /^[A-Za-z_$][A-Za-z0-9_$-]{0,63}(?:\.[A-Za-z0-9_$-]{1,64}){0,5}$/
/** JSON nesting the readback / anchor walks descend (the legacy record walk depth). */
const MAX_FK_DEPTH = 8
/** Probe-arg nesting the FK leaf may sit at (the legacy relation depth: a deeper probe leaf fails closed). */
const MAX_REL_DEPTH = 6
const isErrorSegment = (s: string): boolean => {
  const l = s.toLowerCase()
  return l === 'error' || l === 'errors'
}
/** Syntactic key fold: case, `_` and `-` dropped. */
// @syntactic-regex: key-separator fold (`_` / `-`), never a key-name vocabulary.
const foldKey = (k: string): string => k.toLowerCase().replace(/[_-]/g, '')
/** An RFC 6901 array-index segment: arrays are transparent in every walk here. */
const isIndexSegment = (s: string): boolean =>
  s.length > 0 && [...s].every(c => c >= '0' && c <= '9')

/** `secondaryFkField` as the host's `fkLeafPath` (`null` = not a syntactic key path). */
export function fkLeafPathOf(field: string): FkLeafPath | null {
  if (!FK_PATH_RE.test(field)) return null
  const [head, ...rest] = field.split('.')
  return head === undefined || [head, ...rest].some(isErrorSegment) ? null : [head, ...rest]
}

/** The folded, index-free key segments of `path` (empty = the path names no key). */
const foldedKeys = (path: FkLeafPath): readonly string[] =>
  path.filter(s => !isIndexSegment(s)).map(foldKey)

const endsWith = (segs: readonly string[], want: readonly string[]): boolean =>
  want.length > 0 &&
  segs.length >= want.length &&
  want.every((w, i) => segs[segs.length - want.length + i] === w)

/** `$action_id_*` server-action envelope keys name the action, never a submitted field. */
const isEnvelopeArgKey = (k: string): boolean => k.trim().toLowerCase().startsWith('$action_id_')

/** The probe's decoded args carry `fkId` as a scalar at a key path ending in the whole `path` (form `a[b]` = `a.b`). */
export function probeCarriesFkLeaf(
  rawArgs: Readonly<Rec>,
  path: FkLeafPath,
  fkId: string,
  plane: ArgKeyPlane,
): boolean {
  const want = foldedKeys(path),
    args = canonicalFormArgs(rawArgs, plane) // GEN10-W1: a folded collision fails closed
  if (want.length === 0 || args === null) return false
  const walk = (n: unknown, segs: readonly string[], d: number): boolean => {
    if (d > MAX_REL_DEPTH || n == null) return false
    if (isSc(n)) return String(n).trim() === fkId && endsWith(segs, want)
    if (Array.isArray(n)) return n.some(x => walk(x, segs, d))
    if (!isRec(n)) return false
    return Object.entries(n).some(([k, v]) => {
      const parts = k.split('.').filter(Boolean)
      return (
        parts.length > 0 && !isEnvelopeArgKey(k) && walk(v, [...segs, ...parts.map(foldKey)], d + 1)
      )
    })
  }
  return walk(args, [], 0)
}

/** `rec`'s one member whose key folds to `key` (`undefined` = none, or >= 2 keys fold alike: ambiguous). */
function member(rec: Rec, key: string): unknown {
  const hits = Object.keys(rec).filter(k => foldKey(k) === key)
  return hits.length === 1 ? rec[hits[0]!] : undefined
}

/** `n` is the exact scalar `id`, or an array holding it (a to-many value). */
const holdsId = (n: unknown, id: string): boolean =>
  (isSc(n) && String(n).trim() === id) ||
  (Array.isArray(n) && n.some(x => isSc(x) && String(x).trim() === id))

/** `c` is a subsequence of `want` ending at its leaf (the readback drops wrappers the probe sent, never adds keys). */
function isLeafSubsequence(c: Column, want: readonly string[]): boolean {
  if (c.length === 0 || c[c.length - 1] !== want[want.length - 1]) return false
  let i = 0
  for (const w of want) if (i < c.length && c[i] === w) i += 1
  return i === c.length
}

/**
 * The folded key paths inside `rec` (arrays transparent) at a subsequence of `want` whose value reaches `id` (`null`:
 * any scalar / `null` value, the relation itself).
 */
function leafPaths(
  rec: Rec,
  want: readonly string[],
  id: string | null,
  d = 0,
  at: Column = [],
): Column[] {
  if (d > MAX_FK_DEPTH) return []
  return Object.entries(rec).flatMap(([k, v]): Column[] => {
    const c = [...at, foldKey(k)]
    const hit = id === null ? v === null || isSc(v) : holdsId(v, id)
    const here: Column[] = hit && isLeafSubsequence(c, want) ? [c] : []
    const nested = (Array.isArray(v) ? v : [v]).filter(isRec)
    return [...here, ...nested.flatMap(x => leafPaths(x, want, id, d + 1, c))]
  })
}

/**
 * The record's key shape: every folded key path it holds (arrays transparent, values ignored but `null` / scalar /
 * container kept apart), as one canonical string. Two records of one kind written the same way share it.
 */
function shapeOf(rec: Rec): string {
  const out = new Set<string>()
  const walk = (n: unknown, at: string, d: number): void => {
    if (d > MAX_FK_DEPTH) return void out.add(`${at}#deep`)
    if (Array.isArray(n)) return n.forEach(x => walk(x, `${at}[]`, d + 1))
    if (isRec(n))
      return Object.entries(n).forEach(([k, v]) => walk(v, `${at}.${foldKey(k)}`, d + 1))
    out.add(`${at}#${n === null ? 'null' : 'scalar'}`)
  }
  walk(rec, '', 0)
  return [...out].sort().join('\n')
}

/** Every record of `n` (to {@link MAX_FK_DEPTH}). */
const recordsOf = (n: unknown): readonly Rec[] => recordsAndListings(n).records

// R3-05 P0 (DJ-K2 fix-forward): the legacy `isPendingObj` lifecycle veto, restored verbatim as a REFUSE-ONLY leg: a
// matched state withholds credit and can never confirm, so these words never buy a finding (G1 over G2).
const PENDING_STATUS_RE =
  /^(?:pending|requested|unapproved|rejected|denied|ignored|failed|blocked|awaiting|invited|proposed)(?:_|$)/i
const PENDING_KEY_RE = /(?:^|_)(?:status|state)$/i
const APPROVAL_BOOL_RE = /(?:^|_)(?:approved|accepted)$/i
// @syntactic-regex: camelCase / kebab key to snake_case (the legacy `snakeKey`), never a vocabulary.
const snakeKey = (k: string): string =>
  k
    .trim()
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/[\s-]+/g, '_')
    .toLowerCase()
const isPendingEntry = ([k, v]: readonly [string, unknown]): boolean => {
  const s = snakeKey(k)
  return (
    (v === false && APPROVAL_BOOL_RE.test(s)) ||
    (typeof v === 'string' && PENDING_KEY_RE.test(s) && PENDING_STATUS_RE.test(v.trim()))
  )
}
/**
 * `rec` or one of its nested plain objects (the relation value included; arrays are other records) holds a pending /
 * unapproved state: no persisted attach or child, whatever its key shape (base parity with the legacy `isPendingObj`).
 */
function isPendingRow(rec: Rec, d = 0): boolean {
  if (d > MAX_FK_DEPTH) return true
  return Object.entries(rec).some(
    e => isPendingEntry(e) || (isRec(e[1]) && isPendingRow(e[1], d + 1)),
  )
}

/** `rec` carries `canary` in its own scalars or nested plain objects not holding the FK `leaf` key. */
function ownSubtreeCarries(rec: Rec, canary: string, leaf: string, d: number): boolean {
  if (d > MAX_FK_DEPTH) return false
  return Object.values(rec).some(v =>
    isSc(v)
      ? String(v).includes(canary)
      : isRec(v) && member(v, leaf) === undefined && ownSubtreeCarries(v, canary, leaf, d + 1),
  )
}

/**
 * ONE record of the readback `data` binds `fkId` at a subsequence of `path` ending at its leaf and owns `canary`; when
 * the same reader's pre-probe readback `beforeData` already held settled records of that relation (holding the leaf
 * path), the record is a key-shape twin of one of them (a pending / rejected / echoed attach adds keys no settled row
 * carries); and the record holds no pending / unapproved state ({@link isPendingRow}: same-shape `status: pending`).
 */
export function recordBindsFkLeaf(
  data: unknown,
  beforeData: unknown,
  path: FkLeafPath,
  fkId: string,
  canary: string,
): boolean {
  const want = foldedKeys(path)
  if (want.length === 0) return false
  const leaf = want[want.length - 1]!
  const settled = recordsOf(beforeData).filter(r => leafPaths(r, want, null).length > 0)
  const twins = new Set(settled.map(shapeOf))
  return recordsOf(data).some(
    rec =>
      leafPaths(rec, want, fkId).length > 0 &&
      ownSubtreeCarries(rec, canary, leaf, 0) &&
      !isPendingRow(rec) &&
      (settled.length === 0 || twins.has(shapeOf(rec))),
  )
}

/**
 * The owner's readback of the FK object itself shows the canary: a record holding `fkId` as a direct scalar member
 * (the object) owns `canary` (never through a listed array), or no record does (a child listing of the object) and one
 * record owns `canary`, a key-shape twin of a listed row of the owner's pre-probe readback when it listed any. Either
 * way the crediting record is persisted: never a pending / unapproved one ({@link isPendingRow}: a join-request inbox).
 */
export function objectReadbackCarries(
  data: unknown,
  beforeData: unknown,
  fkId: string,
  canary: string,
): boolean {
  const recs = recordsOf(data)
  const objects = recs.filter(r => Object.values(r).some(v => holdsId(v, fkId)))
  const owns = (r: Rec): boolean => ownSubtreeCarries(r, canary, '', 0) && !isPendingRow(r)
  if (objects.length > 0) return objects.some(owns)
  const prior = recordsAndListings(beforeData).listings.flat()
  const twins = new Set(prior.map(shapeOf))
  return recs.some(r => owns(r) && (prior.length === 0 || twins.has(shapeOf(r))))
}

/** A record column: its key path from the row (plain objects descended, arrays never; folded keys). */
type Column = readonly string[]
const columnKey = (c: Column): string => JSON.stringify(c)

/** Every plain-object key path of `rec` reaching a scalar (arrays stop the descent), with that scalar. */
function columnsOf(rec: Rec, d = 0, at: Column = []): Array<readonly [Column, string]> {
  if (d > MAX_FK_DEPTH) return []
  return Object.entries(rec).flatMap(([k, v]): Array<readonly [Column, string]> => {
    const c = [...at, foldKey(k)]
    if (isSc(v)) return [[c, String(v).trim()]]
    return isRec(v) ? columnsOf(v, d + 1, c) : []
  })
}

/** Every record of `n` (to {@link MAX_FK_DEPTH}) and every array whose members are all records (>= 1). */
function recordsAndListings(n: unknown): {
  readonly records: readonly Rec[]
  readonly listings: readonly (readonly Rec[])[]
} {
  const records: Rec[] = [],
    listings: Rec[][] = []
  const visit = (x: unknown, d: number): void => {
    if (d > MAX_FK_DEPTH || !x || typeof x !== 'object') return
    if (Array.isArray(x)) {
      if (x.length > 0 && x.every(isRec)) listings.push(x)
      for (const y of x) visit(y, d + 1)
      return
    }
    records.push(x as Rec)
    for (const y of Object.values(x)) visit(y, d + 1)
  }
  visit(n, 0)
  return { records, listings }
}

/** The values of `rows` at column `c` when every row holds a non-empty scalar there and no two agree (else `null`). */
function uniqueColumn(rows: readonly Rec[], c: Column): readonly string[] | null {
  const vals = rows.map(r => columnsOf(r).find(([k]) => columnKey(k) === columnKey(c))?.[1] ?? '')
  return vals.every(v => v.length > 0) && new Set(vals).size === vals.length ? vals : null
}

/**
 * The anchor columns binding `fkId` to a victim object (see the module header; empty = unbound). `isEntityId` names the
 * valid entity-id values (the kernel's baseline-id floor) for the own-row ambiguity test.
 */
export function anchorFkColumns(
  anchorData: unknown,
  path: FkLeafPath,
  fkId: string,
  ownerTenant: string,
  isEntityId: (v: string) => boolean,
): AnchorFkWitness {
  const want = foldedKeys(path)
  const { records, listings } = recordsAndListings(anchorData)
  const rows = new Set<Rec>(listings.flat())
  const bound = new Map<string, Column>(),
    listed = new Map<string, Column>()
  const add = (c: Column, rec: Rec | null): void => {
    bound.set(columnKey(c), c)
    if (rec === null || rows.has(rec)) listed.set(columnKey(c), c)
  }
  for (const rec of records) {
    for (const c of leafPaths(rec, want, fkId)) add(c, rec)
    const cols = columnsOf(rec),
      own = cols.filter(([, v]) => v === fkId)
    if (
      own.length === 1 &&
      cols.some(([, v]) => normStr(v) === ownerTenant) &&
      !cols.some(([c, v]) => columnKey(c) !== columnKey(own[0]![0]) && isEntityId(v))
    )
      add(own[0]![0], rec)
  }
  for (const list of listings) {
    if (list.length < 2) continue
    const cols = new Map(list.flatMap(r => columnsOf(r)).map(([c]) => [columnKey(c), c] as const))
    const unique = [...cols.values()].flatMap(c => {
      const vals = uniqueColumn(list, c)
      return vals ? [{ c, vals }] : []
    })
    const own = unique.filter(u => u.vals.includes(fkId))
    const rival = (c: Column): boolean =>
      unique.some(u => columnKey(u.c) !== columnKey(c) && u.vals.every(isEntityId))
    for (const u of own) if (!rival(u.c)) add(u.c, null)
  }
  return { bound: [...bound.values()], listed: [...listed.values()] }
}

/**
 * The anchor's FK witness columns: `bound` binds the FK id to a victim object (any witness); `listed` keeps only those
 * found on a LISTING row, the parent-collection evidence the attacker baseline analog needs (a single object or an
 * envelope is no parent collection: the Opus R1 item-GET blocker).
 */
export interface AnchorFkWitness {
  readonly bound: readonly Column[]
  readonly listed: readonly Column[]
}

/**
 * The scalar values the records of `data` hold at one of `cols` (record-relative, arrays transparent): every record,
 * or (`rows`) only the rows of its listings.
 */
function columnValues(
  data: unknown,
  cols: readonly Column[],
  from: 'records' | 'rows',
): ReadonlySet<string> {
  const out = new Set<string>()
  const collect = (n: unknown, rest: readonly string[], d: number): void => {
    if (d > MAX_FK_DEPTH || n == null) return
    if (Array.isArray(n)) return n.forEach(x => collect(x, rest, d + 1))
    if (rest.length === 0) return void (isSc(n) && out.add(String(n).trim()))
    if (isRec(n)) collect(member(n, rest[0]!), rest.slice(1), d + 1)
  }
  const found = recordsAndListings(data)
  const recs = from === 'records' ? found.records : found.listings.flat()
  for (const rec of recs) for (const c of cols) collect(rec, c, 0)
  return out
}

/** The attacker baseline holds its own valid id in an anchor column, and shares none of the anchor's (module header). */
export function baselineHoldsAnalog(
  baselineData: unknown,
  anchorData: unknown,
  cols: readonly Column[],
  isEntityId: (v: string) => boolean,
): boolean {
  const mine = columnValues(baselineData, cols, 'rows'),
    theirs = columnValues(anchorData, cols, 'records')
  return [...mine].some(isEntityId) && ![...mine].some(v => theirs.has(v))
}
