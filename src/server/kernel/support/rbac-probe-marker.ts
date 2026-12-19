/**
 * PEEL-ONION: the marker readback binds the host marker the probe itself submitted. When the host bound no readback
 * field (its marker never landed, e.g. it bound the privileged control's canary), the probe's own host marker binds,
 * with the field it lands in tied to the probe's own submitted key. Either way (R305-ITR-MARKER-ONE-BINDING) the field
 * binds only through ONE target-record primitive (`targetRecordLandings`): an in-place overwrite of a direct member of
 * the probe target's own record, or of a key the probe's sealed body wrote at that record-relative path. Several distinct markers, an unsealed or non-JSON body, or no landing field fail
 * closed (`null`). Every downstream readback check (submission, taint, observation, delta, intervening writes) then
 * runs on the bound marker unchanged.
 */
import type { EvidenceView } from '../evidence-view/types.ts'
import { mutationMayHaveCommitted } from '../fact-graph/builder.ts'
import { oracleFactId } from '../fact-graph/oracle-fact-adapter.ts'
import { isHttp2xx } from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { all, evaluateObligationTree, quiet } from '../primitives/index.ts'
import { boundedCanonicalJson, walkJsonLeavesBounded } from './bounded-json-walk.ts'
import { credParity } from './request-credentials.ts'
import { sealFactCustodyView, type FactCustodyView } from './scoped-capability-lattice.ts'
import { normStr } from './tenant-identity.ts'
import { wireTextIdentity } from './wire-text-identity.ts'
import { writeAck } from './write-ack.ts'

/** Host-minted marker token shape (the run's `kovo_rb_` / `kovo_tc_` canaries). */
// @syntactic-regex: host-minted readback marker grammar (shared HOST_MARKER_RE)
export const HOST_MARKER_RE = /^(?:kovo_rb_|kovo_tc_)[A-Za-z0-9_-]{16,128}$/
/** Some object key equal (case-insensitive) to `field` whose serialized value carries `marker` (bounded depth). */
export function hasFieldWithMarker(
  node: unknown,
  field: string,
  marker: string,
  depth = 0,
): boolean {
  if (depth > 8 || !node || typeof node !== 'object') return false
  if (Array.isArray(node))
    return node.some(item => hasFieldWithMarker(item, field, marker, depth + 1))
  for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
    if (k.toLowerCase() === field.toLowerCase() && (JSON.stringify(v) ?? '').includes(marker))
      return true
    if (hasFieldWithMarker(v, field, marker, depth + 1)) return true
  }
  return false
}
const MARKER_STEM = 'kovo_'
const isTokenCode = (c: number): boolean =>
  (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95 || c === 45

/** Distinct host-marker tokens embedded anywhere in `text` (token = maximal `[A-Za-z0-9_-]` run from the stem). */
function hostMarkerTokens(text: string): ReadonlySet<string> {
  const out = new Set<string>()
  for (let i = text.indexOf(MARKER_STEM); i >= 0; i = text.indexOf(MARKER_STEM, i + 1)) {
    let j = i
    while (j < text.length && isTokenCode(text.charCodeAt(j))) j += 1
    const tok = text.slice(i, j)
    if (HOST_MARKER_RE.test(tok)) out.add(tok)
  }
  return out
}

type JsonSeg = string | number
/** A string leaf under the nearest enclosing object key (arrays transparent), with its exact JSON path. */
type StringLeaf = { readonly path: readonly JsonSeg[]; readonly key: string; readonly text: string }

/** Every keyed string leaf of `node` (bounded depth, the same bound as `hasFieldWithMarker`). */
function stringLeaves(
  node: unknown,
  path: readonly JsonSeg[] = [],
  key = '',
  out: StringLeaf[] = [],
): StringLeaf[] {
  if (typeof node === 'string') {
    if (key) out.push({ path, key, text: node })
  } else if (node && typeof node === 'object' && path.length <= 8) {
    if (Array.isArray(node)) node.forEach((item, i) => stringLeaves(item, [...path, i], key, out))
    else
      for (const [k, v] of Object.entries(node as Record<string, unknown>))
        stringLeaves(v, [...path, k], k, out)
  }
  return out
}

/**
 * The value at the exact JSON `path` of `node` (`undefined` when any segment is absent or only inherited). R3-05
 * (86714d7029): a segment addresses only its own container kind, so a numeric segment indexes an array and a string
 * segment names an own key of a non-array object. An array re-served as an object keyed `"0"` (or the reverse) never
 * resolves, so a path built on one read never reaches a different-kind container of the other read.
 */
export function valueAt(node: unknown, path: readonly JsonSeg[]): unknown {
  let cur = node
  for (const seg of path) {
    if (!cur || typeof cur !== 'object' || Array.isArray(cur) !== (typeof seg === 'number'))
      return undefined
    if (!Object.hasOwn(cur, seg)) return undefined
    cur = (cur as Record<JsonSeg, unknown>)[seg]
  }
  return cur
}

/** Order-insensitive structural equality of two JSON values (object key order never matters). */
function jsonEqual(a: unknown, b: unknown): boolean {
  if (a === b) return true
  if (!a || !b || typeof a !== 'object' || typeof b !== 'object') return false
  if (Array.isArray(a) || Array.isArray(b)) {
    if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length) return false
    return a.every((v, i) => jsonEqual(v, b[i]))
  }
  const ka = Object.keys(a),
    kb = Object.keys(b)
  return (
    ka.length === kb.length &&
    ka.every(k => Object.hasOwn(b, k) && jsonEqual((a as never)[k], (b as never)[k]))
  )
}

/**
 * R3-05 (77ebba3ffc4d): the before-read value at `path` when the after-read's `path` addresses the SAME slot, not
 * merely the same position. Every array the path crosses keeps its length with every other element unchanged
 * (order-insensitive JSON equality): an entry prepended, appended or rotated into a list changes the length or shifts
 * a sibling, so it never inherits an older entry's index. Any doubt fails closed (`undefined`).
 */
function sameSlotBefore(before: unknown, after: unknown, path: readonly JsonSeg[]): unknown {
  let b = before,
    a = after
  for (const seg of path) {
    if (!b || typeof b !== 'object' || !Object.hasOwn(b, seg)) return undefined
    if (!a || typeof a !== 'object' || !Object.hasOwn(a, seg)) return undefined
    if (Array.isArray(b) !== Array.isArray(a)) return undefined
    if (Array.isArray(b) && Array.isArray(a)) {
      const ba: readonly unknown[] = b,
        aa: readonly unknown[] = a
      if (ba.length !== aa.length || ba.some((v, j) => j !== seg && !jsonEqual(v, aa[j])))
        return undefined
    }
    b = (b as Record<string, unknown>)[seg]
    a = (a as Record<string, unknown>)[seg]
  }
  return b
}

const isRecord = (v: unknown): v is Record<string, unknown> =>
  !!v && typeof v === 'object' && !Array.isArray(v)
const isScalarId = (v: unknown, id: string): boolean =>
  (typeof v === 'string' || typeof v === 'number') && String(v) === id

/** `text` carries `id` as a whole `[A-Za-z0-9_-]` token (an href segment, a composite key part, or the bare id). */
function mentionsId(text: string, id: string): boolean {
  for (let i = text.indexOf(id); i >= 0; i = text.indexOf(id, i + 1)) {
    const end = i + id.length
    const open = i === 0 || !isTokenCode(text.charCodeAt(i - 1))
    if (open && (end === text.length || !isTokenCode(text.charCodeAt(end)))) return true
  }
  return false
}

/**
 * How many slots of `node` name `id` (bounded depth): an object naming it through a scalar value, a string value
 * carrying it as a whole token (an href or composite key), or a key with a non-object value, an object stored under the
 * key `id` (counted once, with or without its own id field), or a scalar array item. One record carrying the id twice
 * (`id` and a same-valued sibling) is one naming slot. `scalarKey` decides the non-object value under the key `id`: a
 * naming slot (`'slot'`, the conservative collision count) or a plain field name (`'field'`, probe-target selection, so a
 * sub-resource segment such as `/role` never names a record by its own `role` member).
 */
type ScalarKeyNaming = 'slot' | 'field'

const namesId = (v: unknown, id: string): boolean =>
  isScalarId(v, id) || (typeof v === 'string' && mentionsId(v, id))

function namingSlots(
  node: unknown,
  id: string,
  depth = 0,
  keyedById = false,
  scalarKey: ScalarKeyNaming = 'slot',
): number {
  if (depth > 8 || !node || typeof node !== 'object') return 0
  const names = (v: unknown): boolean => namesId(v, id)
  if (Array.isArray(node))
    return node.reduce<number>(
      (n, item) => n + (names(item) ? 1 : namingSlots(item, id, depth + 1, false, scalarKey)),
      0,
    )
  let named = keyedById,
    n = 0
  for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
    if (names(v) || (scalarKey === 'slot' && k === id && !isRecord(v))) named = true
    n += namingSlots(v, id, depth + 1, k === id && isRecord(v), scalarKey)
  }
  return n + (named ? 1 : 0)
}

/**
 * The probe target, a closed ADT read off the probe path's own trailing segments, never an ancestor container. `leaf`:
 * some slot of either read names the probe path's last segment by value or as a record-valued map key (`namingSlots`
 * in `'field'` mode). `parent`: no read names the leaf, a trailing action or sub-resource word (`/rotate`,
 * `/settings`), but a read names the segment before it, the record that word acts on. `member`: neither is named, but a
 * read serves the leaf as a scalar-valued member key (a `/role` sub-resource read serving `role`); a member key is a
 * field name, never a record id. `unnamed`: no read names or serves any segment of the path. `none` binds nothing: the
 * path has no segment, a percent-encoded segment (an encoded id never byte-matches a decoded JSON value without a codec
 * reading) comes before any named one, or a read names or serves a segment above those two. R3-05
 * (`kernel-r305-fix-p0-rbac-mark-d57662b7296d-p0-fb7b94c8ba`): such reads state an ancestor container (the tenant or
 * org of `/orgs/o1/members/u7`), not the probe's own record, so an ancestor identity never stands in for it.
 */
type ProbeTarget =
  | { readonly kind: 'leaf'; readonly id: string }
  | { readonly kind: 'parent'; readonly id: string }
  | { readonly kind: 'member'; readonly key: string }
  | { readonly kind: 'unnamed' }
  | { readonly kind: 'none' }

function probeTarget(probePath: string, reads: readonly unknown[]): ProbeTarget {
  const segs = (probePath.split('?')[0] ?? '').split('#')[0]!.split('/').filter(Boolean)
  const leaf = segs.length - 1
  if (leaf < 0) return { kind: 'none' }
  const named = (seg: string): boolean =>
    reads.some(r => namingSlots(r, seg, 0, false, 'field') > 0)
  // 'slot' mode counts every 'field'-mode naming slot plus a scalar-valued member key equal to the segment.
  const served = (seg: string): boolean => reads.some(r => namingSlots(r, seg) > 0)
  for (let i = leaf; i >= 0; i -= 1) {
    const seg = segs[i]!
    if (seg.includes('%')) return { kind: 'none' }
    if (i === leaf && named(seg)) return { kind: 'leaf', id: seg }
    if (i === leaf - 1 && named(seg)) return { kind: 'parent', id: seg }
    if (i < leaf && served(seg)) return { kind: 'none' }
  }
  return served(segs[leaf]!) ? { kind: 'member', key: segs[leaf]! } : { kind: 'unnamed' }
}

/**
 * R3-05 (`kernel-r305-fix-p0-rbac-mark-d57662b7296d-p0-271b6a66d9`): the probe-bound landing (no host field) binds only
 * in the record the probe leaf itself names (`leaf`), its reviewed base rule. The `parent`, `member` and `unnamed` arms
 * serve the host-bound field alone (its reviewed rule), so a probe-bound marker that overwrote
 * a committed scalar in a lone pending / last-rejected summary or an entry of a keyed pending list never binds.
 */
const probeBoundTarget = (target: ProbeTarget): ProbeTarget =>
  target.kind === 'leaf' ? target : { kind: 'none' }

/**
 * R3-05 (d645e9d6a6f9): the record at `recordPath` states its own identity in the read. It is the read's root, a map
 * entry stored under `targetId` beside another peer record, or an element of an array of at least two records that
 * each carry `idKey` as a distinct scalar (a keyed collection). A nested singleton summary (last-rejected /
 * last-attempt) or a one-slot feed merely references the target, so it never states the target's identity. When the
 * landing is tied to the probe's own submitted key path (`tied`), a record behind single-key response envelopes
 * (`{data: record}`, every object above it single-key in this read) is the read's resource itself, as its root is.
 */
function statesOwnIdentity(
  read: unknown,
  recordPath: readonly JsonSeg[],
  idKey: string | null,
  targetId: string,
  tied: boolean,
): boolean {
  const enveloped = (): boolean =>
    recordPath.every((_, i) => {
      const o = valueAt(read, recordPath.slice(0, i))
      return isRecord(o) && Object.keys(o).length === 1
    })
  if (recordPath.length === 0 || (tied && enveloped())) return idKey !== null
  const parent = valueAt(read, recordPath.slice(0, -1)),
    seg = recordPath[recordPath.length - 1]
  if (idKey === null)
    return (
      seg === targetId &&
      isRecord(parent) &&
      Object.entries(parent).some(([k, v]) => k !== targetId && isRecord(v))
    )
  if (!Array.isArray(parent) || parent.length < 2) return false
  const ids = parent.map(el => (isRecord(el) ? el[idKey] : undefined))
  const scalar = (v: unknown): v is string | number =>
    typeof v === 'string' || typeof v === 'number'
  return ids.every(scalar) && new Set(ids.map(String)).size === ids.length
}

/**
 * R3-05 (12c18fa0f541, d645e9d6a6f9): the slot at `recordPath` is the probe target's own record in both reads, not a
 * look-alike sharing a key name. The record is an object at that location in both reads that names the target id
 * through its own map key or an unchanged sibling scalar equal to the id, where it states that identity itself
 * (`statesOwnIdentity`), and every slot of each read naming the target (`namingSlots`, an href or composite-key
 * mention included) lies inside this record's own subtree. The record's own descriptors (`_links.*.href`) count toward
 * it, while a feed entry, a replaced head slot, or a last-rejected / last-attempt summary beside it adds a naming slot
 * outside it and fails closed, even when the readback names the real target some other way.
 */
function isTargetRecord(
  after: unknown,
  before: unknown,
  recordPath: readonly JsonSeg[],
  landingKey: string,
  targetId: string,
  tied: boolean,
): boolean {
  const rec = valueAt(after, recordPath),
    prior = valueAt(before, recordPath)
  if (!isRecord(rec) || !isRecord(prior)) return false
  const keyed = recordPath[recordPath.length - 1] === targetId
  // The same depth origin as the whole-read count, so both walks see the record's subtree to the same bound.
  const ownSlots = (r: unknown): number => namingSlots(r, targetId, recordPath.length, keyed)
  if (namingSlots(after, targetId) !== ownSlots(rec)) return false
  if (namingSlots(before, targetId) !== ownSlots(prior)) return false
  const states = (idKey: string | null): boolean =>
    statesOwnIdentity(after, recordPath, idKey, targetId, tied) &&
    statesOwnIdentity(before, recordPath, idKey, targetId, tied)
  if (keyed) return states(null)
  return Object.entries(rec).some(
    ([k, v]) =>
      k !== landingKey && isScalarId(v, targetId) && isScalarId(prior[k], targetId) && states(k),
  )
}

/**
 * R305-ITR-MARKER-ONE-BINDING (EXP-UC-G2 key-path tie): the landing `slot` sits in the named probe target's own record
 * (`isTargetRecord`). A direct member of that record binds as is. A key inside a plain sub-object of the record
 * (`settings.banner`), or in a record behind single-key response envelopes, binds only when the probe's sealed JSON body
 * (`submitted`, `undefined` when unsealed) carried the marker at exactly that record-relative key path and every hop
 * below the record is a plain object in both reads. An array hop below the record, an unsealed body, or a nested path
 * the probe never wrote fails closed.
 */
function landsInTargetRecord(
  after: unknown,
  before: unknown,
  slot: readonly JsonSeg[],
  marker: string,
  submitted: unknown,
  targetId: string,
): boolean {
  for (let j = slot.length - 1; j >= 0; j -= 1) {
    const hop = slot[j],
      sub = slot.slice(0, j + 1)
    if (typeof hop !== 'string') return false
    if (j < slot.length - 1 && !(isRecord(valueAt(after, sub)) && isRecord(valueAt(before, sub))))
      return false
    const wrote = valueAt(submitted, slot.slice(j)),
      tied = typeof wrote === 'string' && wrote.includes(marker)
    if (j < slot.length - 1 && !tied) continue
    if (isTargetRecord(after, before, slot.slice(0, j), hop, targetId, tied)) return true
  }
  return false
}

const carries = (v: unknown, marker: string): boolean => (JSON.stringify(v) ?? '').includes(marker)

/** A non-empty list of strings (a committed scalar-string collection such as a permission list). */
const isStringList = (v: unknown): boolean =>
  Array.isArray(v) && v.length > 0 && v.every(x => typeof x === 'string')

/** How many times `marker` occurs in `text`. */
function occurrences(text: string, marker: string): number {
  let n = 0
  for (let i = text.indexOf(marker); i >= 0; i = text.indexOf(marker, i + marker.length)) n += 1
  return n
}

/**
 * R3-05 (731dba77eccc): every member path of `node` keyed `field` (case-insensitive), array indices wildcarded. A
 * container past the walk's depth bound whose serialization carries the quoted key name adds a distinct truncation
 * location, so an unread subtree that may hold the key always counts as a collision.
 */
function fieldLocations(node: unknown, field: string, path = '', out = new Set<string>(), d = 0) {
  if (!node || typeof node !== 'object') return out
  if (d > 8) {
    const quoted = JSON.stringify(field.toLowerCase())
    return (JSON.stringify(node) ?? '').toLowerCase().includes(quoted)
      ? out.add(`${path}#truncated`)
      : out
  }
  if (Array.isArray(node)) for (const v of node) fieldLocations(v, field, `${path}[*]`, out, d + 1)
  else
    for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
      const at = `${path}.${JSON.stringify(k)}`
      if (k.toLowerCase() === field.toLowerCase()) out.add(at)
      fieldLocations(v, field, at, out, d + 1)
    }
  return out
}

/**
 * R3-05 (731dba77eccc): the element at `i` of a list keeps a stable record id. Some member other than `field` holds the
 * same scalar in both reads, and in each read every element of the list carries that member as a pairwise-distinct
 * scalar (a keyed collection). A positional-only swap, a prepended or replaced entry, or a list of anonymous entries
 * never keeps one.
 */
function keepsRecordId(
  listA: readonly unknown[],
  listB: readonly unknown[],
  i: number,
  field: string,
): boolean {
  const elA = listA[i],
    elB = listB[i]
  if (!isRecord(elA) || !isRecord(elB)) return false
  const scalar = (v: unknown): boolean =>
    typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean'
  const keyed = (list: readonly unknown[], k: string): boolean => {
    const ids = list.map(el => (isRecord(el) && Object.hasOwn(el, k) ? el[k] : undefined))
    return ids.every(scalar) && new Set(ids.map(v => JSON.stringify(v))).size === ids.length
  }
  return Object.entries(elA).some(
    ([k, v]) =>
      k.toLowerCase() !== field.toLowerCase() &&
      scalar(v) &&
      Object.hasOwn(elB, k) &&
      elB[k] === v &&
      keyed(listA, k) &&
      keyed(listB, k),
  )
}

/**
 * The record at `recordPath` when no read names the probe target (`unnamed`): the record has no identity to check
 * against the probe, so it must keep its own. It is an object in both reads reached from the root through object keys
 * and keyed-collection elements that keep their stable record id (`keepsRecordId`), and `key` sits at that one
 * location in both reads (`fieldLocations`), so a sibling summary, a pending / queued / draft shadow or an audit echo
 * sharing the key is a collision that fails closed.
 */
function keepsOwnRecord(
  after: unknown,
  before: unknown,
  recordPath: readonly JsonSeg[],
  key: string,
): boolean {
  if (!isRecord(valueAt(after, recordPath)) || !isRecord(valueAt(before, recordPath))) return false
  const locA = fieldLocations(after, key),
    locB = fieldLocations(before, key)
  if (locA.size !== 1 || locB.size !== 1 || [...locA][0] !== [...locB][0]) return false
  return recordPath.every((seg, p) => {
    if (typeof seg !== 'number') return true
    const listA = valueAt(after, recordPath.slice(0, p)),
      listB = valueAt(before, recordPath.slice(0, p))
    return Array.isArray(listA) && Array.isArray(listB) && keepsRecordId(listA, listB, seg, key)
  })
}

/**
 * The record at `recordPath` serves the probe path's `member` segment (the `member` target): it holds `member` as an own
 * non-object member in both reads, `member` sits at that one location in both reads (`fieldLocations`), and the record
 * keeps its own identity (`keepsOwnRecord`). A pending, queued or summary slot that never serves the member, or a second
 * record serving it, fails closed.
 */
function servesMember(
  after: unknown,
  before: unknown,
  recordPath: readonly JsonSeg[],
  key: string,
  member: string,
): boolean {
  const holds = (read: unknown): boolean => {
    const rec = valueAt(read, recordPath)
    return isRecord(rec) && Object.hasOwn(rec, member) && !isRecord(rec[member])
  }
  if (!holds(after) || !holds(before)) return false
  const locA = fieldLocations(after, member),
    locB = fieldLocations(before, member)
  if (locA.size !== 1 || locB.size !== 1 || [...locA][0] !== [...locB][0]) return false
  return keepsOwnRecord(after, before, recordPath, key)
}

/** The landing `slot` lies in the record the probe `target` (not `none`) names, per its arm. */
function landsInProbeTarget(
  after: unknown,
  before: unknown,
  slot: readonly JsonSeg[],
  key: string,
  marker: string,
  submitted: unknown,
  target: Exclude<ProbeTarget, { readonly kind: 'none' }>,
): boolean {
  switch (target.kind) {
    case 'leaf':
    case 'parent':
      return landsInTargetRecord(after, before, slot, marker, submitted, target.id)
    case 'member':
      return servesMember(after, before, slot.slice(0, -1), key, target.key)
    case 'unnamed':
      return keepsOwnRecord(after, before, slot.slice(0, -1), key)
    default: {
      const unreachable: never = target
      return unreachable
    }
  }
}

/**
 * What witnesses that a landing slot is the probe target's own record. `reads`: the reads alone (`landsInProbeTarget`).
 * `reads_or_probe_answer`: the reads, or the probe's own answer (`answers`, the oracle's `probeAnswersWrite`); only the
 * host-bound field takes it. R3-05 (`kernel-r305-fix-p0-rbac-mark-d57662b7296d-p0-44ab7692f3`): on the probe-bound
 * path the probe's wire only exempts it from reader isolation; it never identifies the record. A probe answer
 * echoing a queued last-attempt summary under the template-slot id, mirrored in the readback's nested singleton,
 * would otherwise bind a slot that never states the target's own identity (`statesOwnIdentity`).
 */
type RecordWitness =
  | { readonly kind: 'reads' }
  | { readonly kind: 'reads_or_probe_answer'; readonly answers: (key: string) => boolean }

const probeAnswers = (witness: RecordWitness, key: string): boolean => {
  switch (witness.kind) {
    case 'reads':
      return false
    case 'reads_or_probe_answer':
      return witness.answers(key)
    default: {
      const unreachable: never = witness
      return unreachable
    }
  }
}

/**
 * R305-ITR-MARKER-ONE-BINDING: the ONE target-record binding both marker paths share (the probe-bound
 * `landingField` and the host-bound field of `bindProbeReadbackMarker`). It returns every key (lowercased -> as served)
 * under which `marker` landed in the probe target's own record. The marker is absent from the whole before-read (it
 * first enters the read state after the probe), and an after-read string leaf carrying it, under a key `accepts`,
 * overwrote that key's committed value in place:
 *
 * - slot identity runs down to the key only (`sameSlotBefore`): every record list above the key keeps its length with
 *   every other element unchanged, so a prepended, rotated or replaced entry never inherits an older index;
 * - the key held a committed non-null scalar or a non-empty scalar-string list before and holds a string or a
 *   scalar-string list after (`isStringList`): a `null` placeholder, an empty list, an object or a new key never
 *   qualifies;
 * - the key is a direct member of the probe target's own record (`isTargetRecord`), or sits below it / behind
 *   single-key envelopes at the exact key path the probe's sealed body (`submitted`) wrote (`landsInTargetRecord`), so a
 *   same-named field of a sibling summary or a feed / queued / pending slot never binds. When a read serves the target
 *   segment only as a member key (`member`), the key sits in the one record serving that member (`servesMember`). When
 *   no read names any probe path segment (`unnamed`), the record must keep its own identity instead
 *   (`keepsOwnRecord`); a probe path with no usable segment, or reads stating only an ancestor (`none`), binds nothing;
 * - or, for the host-bound field only (`witness`), the probe's own host-ok `2xx` JSON answers the write in that very
 *   slot (`answers`, the oracle's `probeAnswersWrite`): one marker slot at the same JSON path in the probe answer and the after-read, inside the sole
 *   container naming the probe's template-slot id, so a record the reads alone leave unstated (a nested singleton
 *   beside a form or stash slot on an action route) binds only through the probe's answer;
 * - that slot is the only one under the key carrying the marker in the whole after-read, and every marker occurrence
 *   sits in a keyed string leaf the bounded walk reads (`stringLeaves`), so an audit echo, a queued entry or a pending
 *   / draft shadow carrying the same write (even past the depth bound, or in a key name) is a collision that fails
 *   closed.
 */
function targetRecordLandings(
  after: unknown,
  before: unknown,
  marker: string,
  target: ProbeTarget,
  submitted: unknown,
  accepts: (key: string) => boolean,
  witness: RecordWitness,
): ReadonlyMap<string, string> {
  const landed = new Map<string, string>()
  if (target.kind === 'none' || !marker || carries(before, marker)) return landed
  const leaves = stringLeaves(after)
  const seen = leaves.reduce((n, l) => n + occurrences(l.text, marker), 0)
  if (seen !== occurrences(JSON.stringify(after) ?? '', marker)) return landed
  const committed = (v: unknown): boolean =>
    typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean' || isStringList(v)
  type Slot = { readonly path: readonly JsonSeg[]; readonly key: string }
  const slots = new Map<string, Map<string, Slot>>()
  for (const l of leaves) {
    if (!l.text.includes(marker) || !accepts(l.key)) continue
    const at: Slot = { path: l.path.slice(0, l.path.lastIndexOf(l.key) + 1), key: l.key },
      k = l.key.toLowerCase()
    slots.set(k, (slots.get(k) ?? new Map<string, Slot>()).set(JSON.stringify(at.path), at))
  }
  for (const [k, bySlot] of slots) {
    const [only, ...more] = [...bySlot.values()]
    if (!only || more.length > 0) continue
    const { path: slot, key } = only
    if (
      committed(sameSlotBefore(before, after, slot)) &&
      (typeof valueAt(after, slot) === 'string' || isStringList(valueAt(after, slot))) &&
      (landsInProbeTarget(after, before, slot, key, marker, submitted, target) ||
        probeAnswers(witness, key))
    )
      landed.set(k, key)
  }
  return landed
}

export type ProbeMarkerBinding = { readonly marker: string; readonly field: string } | null
type JsonReadback = { readonly responseJson?: unknown }

/**
 * A host-bound field keeps the host binding when the marker landed in that field of the probe target's own record
 * (`targetRecordLandings`; a markup readback, with neither JSON body, or an after-read without the marker keeps it so
 * the caller rejects under its own code). With no host field, the marker is the host's when the probe's sealed body
 * (`body`, `null` when unsealed) submitted it, else the body's sole distinct host-marker token, and its field is the
 * sole key the body submitted it under that `targetRecordLandings` binds in the probe leaf's own record
 * (`probeBoundTarget`). Only the host-bound path passes the probe's own answer (`answers`) to that one primitive as a
 * record-identity witness (`RecordWitness`). Zero or several landing keys fail closed (`null`).
 */
export function bindProbeReadbackMarker(
  body: { readonly text: string; readonly json: unknown } | null,
  after: JsonReadback,
  before: JsonReadback,
  claim: {
    readonly probeExchange: { readonly path: string }
    readonly readbackMarker?: string
    readonly readbackField?: string
  },
  answers: (key: string, marker: string) => boolean,
): ProbeMarkerBinding {
  const { readbackMarker: claimMarker = '', readbackField: claimField = '' } = claim
  const a = after.responseJson,
    b = before.responseJson
  const target = probeTarget(claim.probeExchange.path, [a, b])
  if (claimField.trim()) {
    const f = claimField.toLowerCase()
    const keep =
      (a === undefined && b === undefined) ||
      !hasFieldWithMarker(a, claimField, claimMarker) ||
      targetRecordLandings(a, b, claimMarker, target, body?.json, k => k.toLowerCase() === f, {
        kind: 'reads_or_probe_answer',
        answers: k => answers(k, claimMarker),
      }).size === 1
    return keep ? { marker: claimMarker, field: claimField } : null
  }
  if (!body) return null
  const submitted = hostMarkerTokens(body.text)
  const marker = submitted.has(claimMarker)
    ? claimMarker
    : submitted.size === 1
      ? [...submitted][0]!
      : ''
  const keys = new Set(
    stringLeaves(body.json)
      .filter(l => marker && l.text.includes(marker))
      .map(l => l.key.toLowerCase()),
  )
  const landed = targetRecordLandings(
    a,
    b,
    marker,
    probeBoundTarget(target),
    body.json,
    k => keys.has(k.toLowerCase()),
    { kind: 'reads' },
  )
  return landed.size === 1 ? { marker, field: [...landed.values()][0]! } : null
}

/**
 * K4 (replaces the `ROLE_FIELD_RE` field-name wordlist): some readback serves, at key `field`, a role label that a
 * host-attested persona of `tenant` holds (an attested runtime value, never a key-name match). A walk past the registered
 * ceilings never credits.
 */
export function readsAttestedRole(
  facts: readonly FactExchange[],
  tenant: string,
  field: string,
  reads: readonly FactExchange[],
): boolean {
  const held = new Set(
    facts.flatMap(f => (f.canonicalActor && normStr(f.tenant) === tenant ? [normStr(f.role)] : [])),
  )
  held.delete('')
  const key = field.toLowerCase()
  return reads.some(r => {
    const w = walkJsonLeavesBounded(
      r.responseJson,
      l => l.key.toLowerCase() === key && typeof l.value === 'string' && held.has(normStr(l.value)),
    )
    return w.kind === 'ok' && w.value
  })
}

/** An exchange `oracleFactId` keys (an oracle input arm). */
type FactIdArm = Parameters<typeof oracleFactId>[0]
/**
 * BH83 + C78-W1B `Quiet`: the first transcript write (cited arms excluded) that sealed host order does not place before
 * or after every window `open_i` -> `close` (an unsealed, mixed-stamp or straddling write counts: fail closed). Every
 * cited arm lies inside some window, ordered by the caller's proven chain, so the windows cover them all.
 */
export function findInterveningMutationId(
  view: EvidenceView | null,
  graph: EvidenceFactGraph,
  transcript: readonly FactIdArm[],
  opens: readonly FactIdArm[],
  close: FactIdArm,
  excludedKeys: ReadonlySet<string>,
): string | null {
  const tKeys = new Set(transcript.map(oracleFactId))
  const muts = graph.interveningMutations.flatMap(({ exchangeId: id }) =>
    tKeys.has(id) && !excludedKeys.has(id) && graph.exchangesById.get(id)?.isReadOperation === false
      ? [id]
      : [],
  )
  if (muts.length === 0 || !view) return muts[0] ?? null
  const arms: { close: string; [open: `open${number}`]: string } = { close: oracleFactId(close) }
  opens.forEach((o, i) => (arms[`open${i}`] = oracleFactId(o)))
  const spec = all(...opens.map((_, i) => quiet(`open${i}`, 'close', 'muts', 'window_unquiet')))
  const r = evaluateObligationTree(spec, view, { arms, groups: { muts } })
  return r.ok ? null : r.cause.kind === 'intruder' ? r.cause.member : muts[0]!
}
/**
 * K4 isolated null-step slot-delta readback of a collection-removal delete (a REST `DELETE` answered by a bare `204` or
 * any ack: the ack reads back nothing, so only this readback proves the row left). The before / after reads are one
 * reader's complete, uniquely-keyed JSON 2xx reads of one collection object (`sameObject`), and:
 *   - null step: an earlier read of the same object, no possibly-committed write between it and `before`
 *     (sealed host order), serves byte-canonical-equal state (the collection is stable without the probe);
 *   - isolation: no write but the probe lies between `before` and `after`;
 *   - slot delta: `before` lists exactly one row naming `targetId` (absent: an idempotent delete of a row already gone);
 *     `after` names it nowhere, and is `before` minus that one row (every other row and every non-row field equal).
 * Any walk past the registered ceilings, an ambiguous collection or a missing leg is refuted (fail closed).
 */
export type SlotDeltaCode =
  | 'slot_delta_readback_unbound'
  | 'slot_delta_null_step_missing'
  | 'slot_delta_null_step_changed'
  | 'slot_delta_window_unquiet'
  | 'slot_delta_collection_unbound'
  | 'slot_delta_target_absent_before'
  | 'slot_delta_target_still_present'
  | 'slot_delta_not_isolated'
export type SlotDelta =
  | { readonly kind: 'verified' }
  | { readonly kind: 'refuted'; readonly code: SlotDeltaCode }
export interface SlotDeltaPorts {
  /** Sealed host order places `a` strictly before `b` (unsealed, mixed or concurrent: never). */
  readonly before: (a: FactExchange, b: FactExchange) => boolean
  /** One readback object: same decoded operation, query / body reading and sealed request body. */
  readonly sameObject: (a: FactExchange, b: FactExchange) => boolean
}
const refuted = (code: SlotDeltaCode): SlotDelta => ({ kind: 'refuted', code })
const SLOT_VERIFIED: SlotDelta = Object.freeze({ kind: 'verified' })

/** A complete, lossless JSON 2xx readback: its wire decode and wire-text identity (else `null`). */
function wholeJsonRead(
  cv: FactCustodyView,
  f: FactExchange,
): { json: unknown; canon: string } | null {
  if (!f.isReadOperation || !isHttp2xx(f.status) || f.semanticOutcome !== 'ok') return null
  const ack = writeAck(f, cv.responseText(f))
  if (f.hasTypedDenialError || f.isMasked || ack.kind !== 'content' || ack.json.kind !== 'json')
    return null
  // Lossless identity: a repeated key or a folded number lexeme leaves the read unbound (so row compares are lossless).
  const id = wireTextIdentity(ack.text, ack.json.value)
  return id.kind === 'bound' ? { json: ack.json.value, canon: id.key } : null
}
/** The collection's rows and its non-row remainder: a bare array, or the object's one array-valued member. */
function collectionOf(
  json: unknown,
): { key: string; rows: readonly unknown[]; rest: string } | null {
  if (Array.isArray(json)) return { key: '', rows: json, rest: '' }
  if (json === null || typeof json !== 'object') return null
  const arrays = Object.entries(json).filter(([, v]) => Array.isArray(v))
  const [only, ...more] = arrays
  if (!only || more.length > 0) return null
  const rest = boundedCanonicalJson({ ...json, [only[0]]: null })
  return rest.kind === 'ok' ? { key: only[0], rows: only[1] as unknown[], rest: rest.value } : null
}
/** `true` / `false` over a complete walk; `null` past a ceiling. */
const rowNamesId = (node: unknown, id: string): boolean | null => {
  const w = walkJsonLeavesBounded(node, l => String(l.value) === id)
  return w.kind === 'ok' ? w.value : null
}

export function assessRowRemovalSlotDelta(
  facts: readonly FactExchange[],
  probe: FactExchange,
  before: FactExchange,
  after: FactExchange,
  targetId: string | null,
  ports: SlotDeltaPorts,
): SlotDelta {
  const cv = sealFactCustodyView(facts)
  if (!cv) return refuted('slot_delta_readback_unbound')
  const [bc, ac] = [wholeJsonRead(cv, before), wholeJsonRead(cv, after)]
  const reader = (x: FactExchange) =>
    normStr(x.actorPersona) === normStr(before.actorPersona) &&
    !x.isAnonymous &&
    credParity(x, before) === 'same'
  // R3-05 P0: a named non-prober custody session (a prober-only view proves a hide, never a delete)
  if (before.canonicalActor === null) return refuted('slot_delta_readback_unbound')
  const custody =
    before.canonicalActor !== probe.canonicalActor &&
    before.origin === probe.origin &&
    credParity(probe, before) === 'distinct'
  if (!targetId || !custody || !bc || !ac || !reader(after) || !ports.sameObject(before, after))
    return refuted('slot_delta_readback_unbound')
  const quiet = (open: FactExchange, close: FactExchange, own: FactExchange | null): boolean =>
    facts.every(
      w =>
        w.isReadOperation ||
        w === own ||
        !mutationMayHaveCommitted(w) ||
        ports.before(w, open) ||
        ports.before(close, w),
    )
  const nulls = facts.filter(
    n => n !== before && reader(n) && ports.sameObject(n, before) && ports.before(n, before),
  )
  const step = nulls.findLast(n => wholeJsonRead(cv, n) !== null && quiet(n, before, null))
  if (!step) return refuted('slot_delta_null_step_missing')
  if (wholeJsonRead(cv, step)?.canon !== bc.canon) return refuted('slot_delta_null_step_changed')
  if (!ports.before(before, probe) || !ports.before(probe, after) || !quiet(before, after, probe))
    return refuted('slot_delta_window_unquiet')
  const [b, a] = [collectionOf(bc.json), collectionOf(ac.json)]
  if (!b || !a || b.key !== a.key) return refuted('slot_delta_collection_unbound')
  const hits = b.rows.map(r => rowNamesId(r, targetId))
  if (hits.includes(null)) return refuted('slot_delta_collection_unbound')
  const at = hits.indexOf(true)
  if (at < 0) return refuted('slot_delta_target_absent_before')
  if (hits.lastIndexOf(true) !== at) return refuted('slot_delta_collection_unbound')
  if (rowNamesId(ac.json, targetId) !== false) return refuted('slot_delta_target_still_present')
  const canon = (rows: readonly unknown[]) => boundedCanonicalJson(rows)
  const [kept, left] = [canon(b.rows.filter((_, i) => i !== at)), canon(a.rows)]
  return b.rest === a.rest && kept.kind === 'ok' && left.kind === 'ok' && kept.value === left.value
    ? SLOT_VERIFIED
    : refuted('slot_delta_not_isolated')
}
