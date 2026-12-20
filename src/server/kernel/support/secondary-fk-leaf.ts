/**
 * DJ-K2 G1a: the secondary-FK oracle's structural FK legs over the host's verbatim `fkLeafPath`
 * (`prove-secondary-fk-settlement.ts` joins it with `.` into `secondaryFkField`). No key-name or value vocabulary ever
 * credits or vetoes: the probe, the principal_b anchor and the readback bind through the one path the probe itself sent,
 * compared under a syntactic key fold only (case, `_` and `-` dropped: `projectId` = `project_id`).
 *   - probe: the decoded probe args carry the principal_b FK id as a scalar at a key path ending in the whole `fkLeafPath`;
 *   - anchor: the principal_b anchor's data view carries the FK id as one exact scalar leaf;
 *   - attach ({@link attachRecordsOf}): a record of the readback holds the FK id at a key path that is a subsequence of
 *     `fkLeafPath` ending at its leaf (`team_id`, `team.id`; the wrapper segments a probe sent, e.g. `team.connect.id`,
 *     may drop out, but no foreign key is admitted: an echo under `rejectedConnect` / `input` never matches) and
 *     carries the mutation canary in its own scalars or nested plain objects. A nested array is a collection of other
 *     records and a nested object holding the FK leaf key is a record of its own: neither lends the record its canary.
 *     When the before readback already holds settled rows of that relation, the record must be their key-shape twin;
 *   - own-FK differential ({@link ownFkDifferentialHolds}, pmr-ffcab819c9df): the attach record is credited only beside
 *     the host's two same-request own-FK writes (`own_fk_differential`): the cross record, and one record of each own
 *     write in the control readback, share one key shape and leaf set, and every leaf outside the canary / FK id /
 *     writer tenant / anchor-row relation scalars either matches both own records where they agree (a
 *     creation-invariant leaf: a `status: pending` cross row beside two `status: active` own rows refuses, whatever
 *     the key or value is called) or, where they differ, is a per-row minted value ({@link perRowMintedLeaf}: three
 *     distinct numbers / digit-bearing strings no settled row repeats, a unique `id` / `created_at`; an own pair split
 *     across two lifecycle states is ambiguous and refuses).
 *     The legacy lifecycle wordlist (`isPendingObj`) is deleted: the app's own settled rows are the reference;
 *   - object readback ({@link objectReadbackCarries}): the owner's readback of the FK object itself, where the one
 *     direct object (never a listed child) is a prior version mutated in place: it carries the canary and holds no
 *     non-canary leaf its pre-probe version lacked.
 * The anchor binds the FK id to a principal_b object by one of two value-shape witnesses (`anchorFkColumns`), never by key
 * vocabulary, and the principal_a baseline must hold its own analog (`baselineHoldsAnalog`):
 *   - FK reference: a principal_b record holds the id under the fkLeafPath leaf key (its own rows reference the
 *     parent through the very field the probe writes);
 *   - own row: the id sits in ONE column of a listing of >= 2 rows that is total and pairwise distinct (a row id, never
 *     a value shared by siblings), and no other column of the listing is a total, pairwise-distinct column of valid
 *     entity ids (two candidate row ids: which one names the row is unknowable);
 *   - owner-attributed record: a record holding the id as its ONLY valid entity id that also holds principal_b's
 *     host-attested tenant handle as an exact scalar value (value attribution, never a tenant-marker key name; a lone
 *     row included);
 *   Only a witness on a LISTING row feeds the baseline analog: a single object or envelope is no parent collection
 *   (the R1 item-GET blocker), so parent-collection evidence is structural on both sides, never a route cage;
 *   - analog: principal_a's paired baseline is a LISTING whose rows hold, in one of those columns, a valid id of its
 *     own (only a listing can show principal_b's object absent from principal_a's collection: a single-item read of
 *     principal_a's own object proves nothing about it), and none of its values in those columns is one of the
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
 * The records of the readback `data` that bind `fkId` at a subsequence of `path` ending at its leaf and own `canary`;
 * when the same reader's pre-probe readback `beforeData` already held settled records of that relation (holding the
 * leaf path), only their key-shape twins (a rejected / echoed attach adds keys no settled row carries). Empty = no
 * attach record; the caller credits one only through {@link ownFkDifferentialHolds}.
 */
export function attachRecordsOf(
  data: unknown,
  beforeData: unknown,
  path: FkLeafPath,
  fkId: string,
  canary: string,
): readonly Rec[] {
  const want = foldedKeys(path)
  if (want.length === 0) return []
  const leaf = want[want.length - 1]!
  const settled = recordsOf(beforeData).filter(r => leafPaths(r, want, null).length > 0)
  const twins = new Set(settled.map(shapeOf))
  return recordsOf(data).filter(
    rec =>
      leafPaths(rec, want, fkId).length > 0 &&
      ownSubtreeCarries(rec, canary, leaf, 0) &&
      (settled.length === 0 || twins.has(shapeOf(rec))),
  )
}

/** Empty containers are leaves of their own (`{}` / `[]` keep a record's shape apart from a populated one). */
const EMPTY_OBJECT: unique symbol = Symbol('empty_object')
const EMPTY_ARRAY: unique symbol = Symbol('empty_array')
type LeafValue = string | number | boolean | null | typeof EMPTY_OBJECT | typeof EMPTY_ARRAY
/** One leaf of a record: its folded key path (array members as `[i]`) and its value. */
interface Leaf {
  readonly path: Column
  readonly v: LeafValue
}

/**
 * Every leaf of `rec` keyed by its folded path (plain objects and arrays descended, array members indexed). `null`
 * (fail closed) past {@link MAX_FK_DEPTH}, on a folded key collision, or on a non-JSON value.
 */
function leafMapOf(rec: Rec): ReadonlyMap<string, Leaf> | null {
  const out = new Map<string, Leaf>()
  let ok = true
  const put = (path: Column, v: LeafValue): void => {
    const k = columnKey(path)
    if (out.has(k)) ok = false
    else out.set(k, { path, v })
  }
  const walk = (n: unknown, at: Column, d: number): void => {
    if (!ok) return
    if (d > MAX_FK_DEPTH) return void (ok = false)
    if (Array.isArray(n)) {
      if (n.length === 0) return put(at, EMPTY_ARRAY)
      return n.forEach((x, i) => walk(x, [...at, `[${i}]`], d + 1))
    }
    if (isRec(n)) {
      const es = Object.entries(n)
      if (es.length === 0) return put(at, EMPTY_OBJECT)
      return es.forEach(([k, v]) => walk(v, [...at, foldKey(k)], d + 1))
    }
    if (n === null || typeof n === 'string' || typeof n === 'boolean') return put(at, n)
    if (typeof n === 'number' && Number.isFinite(n)) return put(at, n)
    ok = false
  }
  walk(rec, [], 0)
  return ok ? out : null
}

const kindOf = (v: LeafValue): string =>
  v === null ? 'null' : v === EMPTY_OBJECT ? 'object' : v === EMPTY_ARRAY ? 'array' : typeof v
const scalarText = (v: LeafValue): string | null =>
  typeof v === 'string' || typeof v === 'number' ? String(v).trim() : null
const sameLeaf = (a: LeafValue, b: LeafValue): boolean => kindOf(a) === kindOf(b) && a === b
const hasDigit = (s: string): boolean => [...s].some(c => c >= '0' && c <= '9')

/**
 * kernel-pmr-ffcab819c9df-p0: a leaf where the two identical own writes differ is credited only as a per-row minted
 * value (`id`, `created_at`, a uuid), never as an ambiguous lifecycle state (`active` / `held` own rows beside a
 * `pending` cross row): the three values are pairwise distinct (a two-valued leaf can never be unique across three
 * rows), each is a finite number or a digit-bearing string (an all-letter token is indistinguishable from a server
 * enum word, as `value-provenance.ts` E4), and no other row of the record's shape (`peers`: every same-shape record of
 * the three readbacks carrying none of the canaries) holds any of them at that column. Refuse-only: fails closed.
 */
function perRowMintedLeaf(
  key: string,
  values: readonly [LeafValue, LeafValue, LeafValue],
  peers: readonly (ReadonlyMap<string, Leaf> | null)[],
): boolean {
  const texts = values.map(v =>
    (typeof v === 'number' && Number.isFinite(v)) || (typeof v === 'string' && hasDigit(v))
      ? scalarText(v)
      : null,
  )
  if (texts.some(t => t === null || t === '') || new Set(texts).size !== 3) return false
  return peers.every(m => {
    if (!m) return false
    const t = scalarText(m.get(key)?.v ?? null)
    return t === null || !texts.includes(t)
  })
}

/** One arm of the own-FK differential: the readback data, the FK id written, and its writer's tenant handle. */
interface DifferentialArm {
  readonly data: unknown
  readonly fkId: string
  readonly writerTenant: string
  /** The data whose records holding `fkId` as a direct scalar member are that FK object's rows (relation scalars). */
  readonly relationRows: unknown
}

/** The cross arm: the probe's readback `afterRead` (with its pre-probe `beforeRead`) and its mutation canary. */
export interface CrossAttachArm extends DifferentialArm {
  readonly beforeData: unknown
  readonly canary: string
}

/** The own arm: the control readback holding both own writes, under their two host-minted canaries. */
export interface OwnAttachArm extends DifferentialArm {
  readonly canaries: readonly [string, string]
}

/** The scalar leaves of the records in `n` holding `fkId` as a direct scalar member (the FK object's rows). */
function relationRowsOf(n: unknown, fkId: string): readonly Rec[] {
  return recordsOf(n).filter(r => Object.values(r).some(v => isSc(v) && String(v).trim() === fkId))
}

/** `v` equals the scalar some FK object row holds under the folded key `k`. */
const rowHolds = (rows: readonly Rec[], k: string, v: LeafValue): boolean =>
  rows.some(r => {
    const m = member(r, k)
    return (m === null || isSc(m) || typeof m === 'boolean') && sameLeaf(m, v)
  })

/**
 * The cross attach record `x` and the own records `o1` / `o2` pass the differential (module header): one key shape and
 * one leaf set; every leaf outside the canary / FK id / writer tenant / anchor-row relation scalars matches where the
 * own records agree and, where they differ, keeps one scalar type and is a per-row minted value
 * ({@link perRowMintedLeaf}).
 */
function differentialHolds(
  path: FkLeafPath,
  cross: CrossAttachArm,
  own: OwnAttachArm,
  x: Rec,
  o1: Rec,
  o2: Rec,
  peers: readonly (ReadonlyMap<string, Leaf> | null)[],
): boolean {
  if (shapeOf(x) !== shapeOf(o1) || shapeOf(x) !== shapeOf(o2)) return false
  const [mx, m1, m2] = [leafMapOf(x), leafMapOf(o1), leafMapOf(o2)]
  if (!mx || !m1 || !m2 || mx.size !== m1.size || mx.size !== m2.size) return false
  const fkLeaf = foldedKeys(path).at(-1) ?? ''
  // A nested relation object holding the FK leaf (never the record root) may carry its own FK object's row scalars.
  const relationHolds = (m: ReadonlyMap<string, Leaf>, parent: Column, id: string): boolean =>
    parent.length > 0 && scalarText(m.get(columnKey([...parent, fkLeaf]))?.v ?? null) === id
  const crossRows = relationRowsOf(cross.relationRows, cross.fkId),
    ownRows = relationRowsOf(own.relationRows, own.fkId)
  const [c1, c2] = own.canaries
  for (const [k, lx] of mx) {
    const l1 = m1.get(k),
      l2 = m2.get(k)
    if (!l1 || !l2) return false
    const vx = lx.v,
      v1 = l1.v,
      v2 = l2.v
    const tx = scalarText(vx),
      t1 = scalarText(v1),
      t2 = scalarText(v2)
    const canaryLeaf =
      typeof vx === 'string' &&
      typeof v1 === 'string' &&
      typeof v2 === 'string' &&
      vx.includes(cross.canary) &&
      v1.includes(c1) &&
      v2.includes(c2)
    const idLeaf = tx === cross.fkId && t1 === own.fkId && t2 === own.fkId
    const tenantLeaf =
      tx !== null &&
      t1 !== null &&
      t2 !== null &&
      normStr(tx) === normStr(cross.writerTenant) &&
      normStr(t1) === normStr(own.writerTenant) &&
      normStr(t2) === normStr(own.writerTenant)
    const leafKey = lx.path[lx.path.length - 1] ?? '',
      parent = lx.path.slice(0, -1)
    const relationLeaf =
      leafKey !== fkLeaf &&
      relationHolds(mx, parent, cross.fkId) &&
      relationHolds(m1, parent, own.fkId) &&
      relationHolds(m2, parent, own.fkId) &&
      rowHolds(crossRows, leafKey, vx) &&
      rowHolds(ownRows, leafKey, v1) &&
      rowHolds(ownRows, leafKey, v2)
    if (canaryLeaf || idLeaf || tenantLeaf || relationLeaf) continue
    if (sameLeaf(v1, v2)) {
      if (!sameLeaf(vx, v1)) return false
    } else if (kindOf(vx) !== kindOf(v1) || kindOf(v1) !== kindOf(v2)) return false
    else if (!perRowMintedLeaf(k, [vx, v1, v2], peers)) return false
  }
  return true
}

/**
 * pmr-ffcab819c9df own-FK differential (module header): an attach record of the cross readback (the probe's FK id and
 * mutation canary, {@link attachRecordsOf}) and two DISTINCT records of the own control readback, one per own write
 * (its FK id and own canary, the other own canary absent), that pass {@link differentialHolds}. Only ever credits beside
 * the host's two real own writes: the app's own rows are the reference, never a state vocabulary.
 */
export function ownFkDifferentialHolds(
  path: FkLeafPath,
  cross: CrossAttachArm,
  own: OwnAttachArm,
): boolean {
  const [c1, c2] = own.canaries
  if (c1 === c2 || c1 === cross.canary || c2 === cross.canary) return false
  const xs = attachRecordsOf(cross.data, cross.beforeData, path, cross.fkId, cross.canary).filter(
    r => !carries(r, c1) && !carries(r, c2),
  )
  const ownOf = (mine: string, other: string): readonly Rec[] =>
    attachRecordsOf(own.data, undefined, path, own.fkId, mine).filter(
      r => !carries(r, other) && !carries(r, cross.canary),
    )
  const o1s = ownOf(c1, c2),
    o2s = ownOf(c2, c1)
  // The settled rows beside the three arms (no canary): a per-row minted value none of them may repeat.
  const peerRecs = [cross.beforeData, cross.data, own.data]
    .flatMap(recordsOf)
    .filter(r => !carriesAny(r, [c1, c2, cross.canary]))
  return xs.some(x => {
    const peers = peerRecs.filter(r => shapeOf(r) === shapeOf(x)).map(leafMapOf)
    return o1s.some(o1 =>
      o2s.some(o2 => o1 !== o2 && differentialHolds(path, cross, own, x, o1, o2, peers)),
    )
  })
}

/** `rec` holds `canary` anywhere in its subtree (arrays included). */
function carries(rec: Rec, canary: string): boolean {
  return carriesAny(rec, [canary])
}

/** `rec` holds one of `canaries` anywhere in its subtree (an unreadable record counts as carrying). */
function carriesAny(rec: Rec, canaries: readonly string[]): boolean {
  const m = leafMapOf(rec)
  return (
    m === null ||
    [...m.values()].some(({ v }) => typeof v === 'string' && canaries.some(c => v.includes(c)))
  )
}

/** The records of `n` reachable from its root through plain objects only (never a listed array member). */
function directRecordsOf(n: unknown, d = 0): readonly Rec[] {
  if (d > MAX_FK_DEPTH || !isRec(n)) return []
  return [n, ...Object.values(n).flatMap(v => directRecordsOf(v, d + 1))]
}

/**
 * The owner's readback of the FK object itself shows the canary through an in-place mutation of a prior version: the
 * ONE direct record (reachable through plain objects only, never a listed child) holding `fkId` as a direct scalar
 * member owns `canary`, and its pre-probe readback held exactly one such record, under the same FK column, whose leaf
 * set covers every non-canary leaf of the mutated record (0 fresh non-canary leaves: a request, approval or state the
 * probe added beside the object is never credited). A child listing of the object no longer credits (pmr-ffcab819c9df).
 */
export function objectReadbackCarries(
  data: unknown,
  beforeData: unknown,
  fkId: string,
  canary: string,
): boolean {
  const objectsOf = (n: unknown): readonly Rec[] =>
    directRecordsOf(n).filter(r => Object.values(r).some(v => isSc(v) && String(v).trim() === fkId))
  const after = objectsOf(data),
    before = objectsOf(beforeData)
  if (after.length !== 1 || before.length !== 1) return false
  const [a, b] = [after[0]!, before[0]!]
  const [ma, mb] = [leafMapOf(a), leafMapOf(b)]
  if (!ma || !mb || !ownSubtreeCarries(a, canary, '', 0) || carries(b, canary)) return false
  const fkColsOf = (m: ReadonlyMap<string, Leaf>): string =>
    [...m]
      .filter(([, l]) => scalarText(l.v) === fkId && l.path.length === 1)
      .map(([k]) => k)
      .sort()
      .join('\n')
  const fresh = [...ma].filter(
    ([k, l]) => !mb.has(k) && !(typeof l.v === 'string' && l.v.includes(canary)),
  )
  return fkColsOf(ma) !== '' && fkColsOf(ma) === fkColsOf(mb) && fresh.length === 0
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

/**
 * The ids the attacker baseline lists in an anchor column (its own analog FK objects): the `own_fk_differential` own FK
 * id is one of them on the prober's plane (the host picks it, the kernel re-checks membership).
 */
export function baselineAnalogIds(
  baselineData: unknown,
  cols: readonly Column[],
): ReadonlySet<string> {
  return columnValues(baselineData, cols, 'rows')
}

/** One host own-FK write: the probe's verbatim replay at the own FK id under a fresh host-minted mutation canary. */
export interface OwnFkWriteArm<E> {
  readonly exchange: E
  readonly canary: string
}

/**
 * pmr-ffcab819c9df: the host-brokered attach-effect witness of a `secondary_fk_write` round (`prove-secondary-fk-own-
 * control.ts`), sent strictly after `afterRead`: two verbatim replays of the probe by the readback's principal at its own
 * FK id (`ownFkId`: the prober's baseline analog, or the victim FK id itself on the owner's plane), then the exact
 * `afterRead` request again (`controlAfterRead`). Absent, no attach record is ever credited.
 */
export interface SecondaryFkAttachWitness<E> {
  readonly kind: 'own_fk_differential'
  readonly ownFkId: string
  readonly ownWrites: readonly [OwnFkWriteArm<E>, OwnFkWriteArm<E>]
  readonly controlAfterRead: E
}
