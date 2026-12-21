/**
 * DJ-BHW S1: the request KEY-carrier grammar under `object-address-planes.ts` `decodeKeyAddressSlots` (k2 support leaf;
 * pure, sync, zero-I/O, zero-regex, zero-wordlist).
 *
 * A body-addressed write names an entity by a map KEY, never a value: `items[<h>][qty]=2` (a bracketed form key) or
 * `{"items":{"<h>":{"qty":2}}}` (a JSON object key). This grammar reads those keys exactly as sent (case kept: a
 * case-sensitive server tells `Ab` from `ab`) and is isolated from the value planes: nothing here ever reaches
 * `DecodedAddressPlanes.slots`, so no value-slot reader sees a key.
 *  - Form keys (query and `application/x-www-form-urlencoded` body): `name[s1]..[sn]`; every bracketed segment is one
 *    `form_key` slot under its container spelling, sibling subfields (`[price]`, `[qty]`) grouped into `childKeys`.
 *    Fail closed (`unmodeled_envelope`) on an unclosed or empty bracket, text after a `]`, a `.` or space in a
 *    bracketed key or a top-level name (`items.B[price]`, `items.B.price`), more than
 *    {@link FORM_KEY_BRACKET_DEPTH} segments, or a prototype segment; `duplicate_key` on two keys folding equal, a key
 *    spelled again as another key's bracket prefix, or one top-level name split across the query and the body (two
 *    readers may merge or shadow them).
 *  - JSON keys: every key whose value is a plain object is a `body_json_key` slot at its RFC 6901 parent pointer,
 *    its direct keys its `childKeys`; every other key is an `incidental` occurrence (it still counts for uniqueness).
 *    Fail closed on a prototype key, a pointer component holding `.`, `[`, `(`, `~` or `/` (a dotted / bracketed alias
 *    a server may expand), two sibling keys folding equal, a query name folding equal to a root JSON key
 *    (`duplicate_key`), or a walk past the registered JSON ceilings.
 * Query bracket segments and top-level names are `incidental` too: a handle there is a second occurrence.
 */
import {
  parseDecodedFormUrlEncodedPlane,
  parseDecodedQueryPlane,
  type DecodedParamPlaneParse,
} from '../../core/http/decoded-param-plane.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import { KERNEL_JSON_WALK_MAX_DEPTH, KERNEL_JSON_WALK_MAX_NODES } from './bounded-json-walk.ts'

/** A key plane this grammar cannot read exactly (the `object-address-planes.ts` `AddressPlaneGap` vocabulary). */
export type KeyPlaneGap = 'duplicate_key' | 'unreadable_plane' | 'unmodeled_envelope'

/** Where one map KEY sits; never a member of the value planes (`DecodedAddressPlanes`). */
export type KeyAddressCarrier =
  | { readonly plane: 'form_key'; readonly containerKey: string; readonly keyIndex: number }
  /** `parentPointer`: the RFC 6901 pointer of the JSON object holding the key (`''` = the root object). */
  | { readonly plane: 'body_json_key'; readonly parentPointer: string }

/** One decoded map-key slot: `exact` the key as sent, `folded` lower-cased, `childKeys` its direct subfield keys. */
export interface KeyAddressSlot {
  readonly carrier: KeyAddressCarrier
  readonly exact: string
  readonly folded: string
  readonly childKeys: readonly string[]
}

/**
 * The key planes of one request: its key `slots`, the folded `incidental` keys that are no slot (a top-level name, a
 * query bracket segment, a JSON key holding a scalar or array) yet still count toward uniqueness, or a `gap`.
 */
export interface DecodedKeyAddressPlane {
  readonly slots: readonly KeyAddressSlot[]
  readonly incidental: readonly string[]
  readonly gap: KeyPlaneGap | null
}

/** A body as the key grammar reads it. */
export type KeyCarrierBody =
  | { readonly kind: 'none' }
  | { readonly kind: 'form'; readonly text: string }
  | { readonly kind: 'json'; readonly text: string }

/** Keys a JS reader resolves through the prototype chain instead of an own map entry. */
const PROTOTYPE_KEYS: ReadonlySet<string> = new Set(['__proto__', 'constructor', 'prototype'])
/** Past this many bracketed segments server decoders disagree (one folds the remainder into one literal segment). */
const FORM_KEY_BRACKET_DEPTH = 4
/** Characters that let a server read a JSON key as a path of its own (dotted / bracketed / pointer-escaped alias). */
const POINTER_UNSAFE = ['.', '[', '(', '~', '/'] as const

const undecided = (gap: KeyPlaneGap): DecodedKeyAddressPlane => ({
  slots: [],
  incidental: [],
  gap,
})

/** `name[s1]..[sn]` as its segments (a key with no bracket is one segment); `null`: not exactly that grammar. */
function bracketSegments(key: string): readonly string[] | null {
  const bad = (s: string): boolean =>
    s === '' || s.includes('[') || s.includes('.') || s.includes(' ') || PROTOTYPE_KEYS.has(s)
  const open = key.indexOf('[')
  const name = open < 0 ? key : key.slice(0, open)
  // A dotted or spaced top-level name (`items.B.price`, bracketless too) is a path some servers expand or rename.
  if (name.includes(']') || bad(name)) return null
  if (open < 0) return [key]
  const out = [name]
  for (let i = open; i < key.length;) {
    const close = key.indexOf(']', i)
    if (key[i] !== '[' || close < 0) return null
    out.push(key.slice(i + 1, close))
    i = close + 1
  }
  return out.length - 1 > FORM_KEY_BRACKET_DEPTH || out.some(bad) ? null : out
}

/** The container spelling of the first `k` segments (`items`, `items[h]`). */
const containerOf = (segments: readonly string[], k: number): string =>
  segments[0]! +
  segments
    .slice(1, k)
    .map(s => `[${s}]`)
    .join('')

/** Every key of a param plane exactly as sent (`null` + gap: malformed, or two keys repeated or folding equal). */
function exactKeys(
  parse: DecodedParamPlaneParse,
): { readonly keys: readonly (readonly string[])[] } | { readonly gap: KeyPlaneGap } {
  if (parse.kind === 'malformed_percent_encoding') return { gap: 'unreadable_plane' }
  if (parse.kind === 'ambiguous_duplicate_key') return { gap: 'duplicate_key' }
  const raw = parse.entries.map(([k]) => String(k))
  if (new Set(raw.map(k => k.toLowerCase())).size !== raw.length) return { gap: 'duplicate_key' }
  const keys = raw.map(bracketSegments)
  return keys.every(s => s !== null) ? { keys } : { gap: 'unmodeled_envelope' }
}

/** The `form_key` slots of the form body keys `form`, beside the query keys `query` (see the module header). */
function formKeyPlane(
  query: readonly (readonly string[])[],
  form: readonly (readonly string[])[],
): DecodedKeyAddressPlane {
  const fold = (s: readonly string[]): string => containerOf(s, s.length).toLowerCase()
  const all = new Set([...query, ...form].map(fold))
  if (all.size !== query.length + form.length) return undecided('duplicate_key')
  for (const s of [...query, ...form])
    for (let k = 1; k < s.length; k += 1)
      if (all.has(containerOf(s, k).toLowerCase())) return undecided('duplicate_key')
  const queryNames = new Set(query.map(s => s[0]!.toLowerCase()))
  if (form.some(s => queryNames.has(s[0]!.toLowerCase()))) return undecided('duplicate_key')
  const groups = new Map<string, { slot: KeyAddressSlot; children: Set<string> }>()
  for (const s of form)
    for (let k = 1; k < s.length; k += 1) {
      const containerKey = containerOf(s, k)
      const id = JSON.stringify([containerKey, k, s[k]])
      const group = groups.get(id) ?? {
        slot: {
          carrier: { plane: 'form_key', containerKey, keyIndex: k },
          exact: s[k]!,
          folded: s[k]!.toLowerCase(),
          childKeys: [],
        },
        children: new Set<string>(),
      }
      if (k + 1 < s.length) group.children.add(s[k + 1]!)
      groups.set(id, group)
    }
  const slots = [...groups.values()].map(g => ({ ...g.slot, childKeys: [...g.children] }))
  const incidental = [
    ...[...query, ...form].map(s => s[0]!.toLowerCase()),
    ...query.flatMap(s => s.slice(1).map(seg => seg.toLowerCase())),
  ]
  return { slots, incidental, gap: null }
}

const isContainer = (v: unknown): v is object => typeof v === 'object' && v !== null

/** The `body_json_key` slots of one JSON body (see the module header). */
function jsonKeyPlane(text: string, query: readonly (readonly string[])[]): DecodedKeyAddressPlane {
  const wire = parseWireJsonText(text)
  if (wire.kind === 'duplicate_key') return undecided('duplicate_key')
  if (wire.kind !== 'unique') return undecided('unreadable_plane')
  // A query name spelling a root JSON key: a server merging query and body params reads one, the other, or both.
  const root = isContainer(wire.value) && !Array.isArray(wire.value) ? Object.keys(wire.value) : []
  const queryNames = new Set(query.map(s => s[0]!.toLowerCase()))
  if (root.some(k => queryNames.has(k.toLowerCase()))) return undecided('duplicate_key')
  const slots: KeyAddressSlot[] = []
  const incidental = query.flatMap(s => s.map(seg => seg.toLowerCase()))
  const stack: { readonly node: unknown; readonly pointer: string; readonly depth: number }[] = [
    { node: wire.value, pointer: '', depth: 0 },
  ]
  let nodes = 0
  for (let top = stack.pop(); top !== undefined; top = stack.pop()) {
    nodes += 1
    if (nodes > KERNEL_JSON_WALK_MAX_NODES || top.depth > KERNEL_JSON_WALK_MAX_DEPTH)
      return undecided('unreadable_plane')
    const { node, pointer, depth } = top
    if (Array.isArray(node)) {
      node.forEach((child, i) =>
        stack.push({ node: child, pointer: `${pointer}/${i}`, depth: depth + 1 }),
      )
      continue
    }
    if (!isContainer(node)) continue
    const entries = Object.entries(node)
    if (new Set(entries.map(([k]) => k.toLowerCase())).size !== entries.length)
      return undecided('duplicate_key')
    for (const [key, child] of entries) {
      if (PROTOTYPE_KEYS.has(key)) return undecided('unmodeled_envelope')
      if (!isContainer(child)) {
        incidental.push(key.toLowerCase())
        continue
      }
      if (POINTER_UNSAFE.some(c => key.includes(c))) return undecided('unmodeled_envelope')
      if (Array.isArray(child)) incidental.push(key.toLowerCase())
      else
        slots.push({
          carrier: { plane: 'body_json_key', parentPointer: pointer },
          exact: key,
          folded: key.toLowerCase(),
          childKeys: Object.keys(child),
        })
      stack.push({ node: child, pointer: `${pointer}/${key}`, depth: depth + 1 })
    }
  }
  return { slots, incidental, gap: null }
}

/** The key slots of one request's raw query and body (the envelope routed by `decodeKeyAddressSlots`). */
export function decodeKeyCarriers(query: string, body: KeyCarrierBody): DecodedKeyAddressPlane {
  const q = exactKeys(parseDecodedQueryPlane(query))
  if ('gap' in q) return undecided(q.gap)
  if (body.kind === 'json') return jsonKeyPlane(body.text, q.keys)
  const f =
    body.kind === 'form' ? exactKeys(parseDecodedFormUrlEncodedPlane(body.text)) : { keys: [] }
  return 'gap' in f ? undecided(f.gap) : formKeyPlane(q.keys, f.keys)
}

/** Where a handle sits among one request's key slots. */
export type KeySlotMatch =
  | { readonly kind: 'slot'; readonly slot: KeyAddressSlot }
  | { readonly kind: 'unbound' }
  | { readonly kind: 'ambiguous' }

/**
 * The ONE key slot spelling `handle` verbatim. Every key folding equal to it counts toward uniqueness (a slot or an
 * incidental key: a second copy is `ambiguous`); a lone folded-only match (a case-fold alias) or a lone non-slot key is
 * `unbound`. A plane with a gap never reaches here (`decodeKeyAddressSlots` callers refuse it first).
 */
export function uniqueKeySlot(plane: DecodedKeyAddressPlane, handle: string): KeySlotMatch {
  const key = handle.toLowerCase()
  const hits = plane.slots.filter(s => s.folded === key)
  const count = hits.length + plane.incidental.filter(t => t === key).length
  if (count > 1) return { kind: 'ambiguous' }
  const slot = hits[0]
  return count === 1 && slot !== undefined && slot.exact === handle
    ? { kind: 'slot', slot }
    : { kind: 'unbound' }
}

/** Whether two key carriers are one position (plane, container and index, or parent pointer). */
export function sameKeyCarrier(a: KeyAddressCarrier, b: KeyAddressCarrier): boolean {
  if (a.plane === 'form_key')
    return b.plane === 'form_key' && a.containerKey === b.containerKey && a.keyIndex === b.keyIndex
  return b.plane === 'body_json_key' && a.parentPointer === b.parentPointer
}
