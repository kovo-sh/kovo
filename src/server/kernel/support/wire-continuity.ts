/**
 * Pure `k2` support for the `protocol-state` liveness controls: whether one read replayed around the probe was served again
 * what it was served before (sync, zero-I/O, no field names, no regexes, no depth ceiling).
 *
 * One read before the probe ({@link wireResponseContinued}) asks that every value repeats. Two reads before it
 * ({@link wireResponseContinuedFrom}, recall-2221ec0c12) measure which scalars of a live page move on their own (a clock, a
 * request id, a countdown, a rotated token); every other value must still repeat.
 */
import { assertNever } from '../wire-body-dispatch.ts'

export type Obj = Readonly<Record<string, unknown>>
export const isRecord = (v: unknown): v is Obj =>
  typeof v === 'object' && v !== null && !Array.isArray(v)
/** GraphQL's own type-name field: served whether or not a session is live, so it is no data. */
export const isMetaField = (k: string): boolean => k === '__typename'

/** The response plane of an observed body that is not JSON. */
export const NOT_JSON: unique symbol = Symbol('not-json')
/** One arm's sealed response: its decoded JSON ({@link NOT_JSON} = observed non-JSON text) and its raw text. */
export interface WireResponse {
  readonly response: unknown
  readonly responseText: string
}
/** Interned ids of one JSON node: equal `value` = the same JSON, equal `shape` = the same value-free structure. */
interface NodeIds {
  readonly value: number
  readonly shape: number
}
type IdsOf = (v: unknown) => NodeIds

/**
 * Interns every node below `roots` bottom-up, so any two subtrees compare in one step. A shape is the object's keys and
 * leaf types (`z` = `null`, so `null` never shares a shape with a string); an array's is the set of its element shapes.
 */
function internJson(roots: readonly unknown[]): IdsOf {
  const table = new Map<string, number>()
  const intern = (key: string): number => {
    const id = table.get(key) ?? table.size
    table.set(key, id)
    return id
  }
  const nodes = new Map<object, NodeIds>()
  const idsOf: IdsOf = v => {
    if (v === null) return { value: intern('z'), shape: intern('z') }
    if (typeof v === 'object') return nodes.get(v)!
    return { value: intern(`${typeof v}:${String(v)}`), shape: intern(typeof v) }
  }
  // Explicit stack: a parsed document is finite, so no depth ceiling.
  const stack = roots.map(v => ({ v, childrenDone: false }))
  while (stack.length > 0) {
    const { v, childrenDone } = stack.pop()!
    if (typeof v !== 'object' || v === null) continue
    if (!childrenDone) {
      stack.push({ v, childrenDone: true })
      for (const c of Object.values(v)) stack.push({ v: c, childrenDone: false })
    } else if (Array.isArray(v)) {
      const ids = v.map(idsOf)
      const shapes = [...new Set(ids.map(i => i.shape))].sort((x, y) => x - y)
      nodes.set(v, {
        value: intern(`[${ids.map(i => i.value).join()}]`),
        shape: intern(`shape[${shapes.join()}]`),
      })
    } else {
      const members = Object.keys(v)
        .sort()
        .map(k => ({ k: JSON.stringify(k), ids: idsOf((v as Obj)[k]) }))
      nodes.set(v, {
        value: intern(`{${members.map(m => `${m.k}:${m.ids.value}`).join()}}`),
        shape: intern(`shape{${members.map(m => `${m.k}:${m.ids.shape}`).join()}}`),
      })
    }
  }
  return idsOf
}

/** A comparison step: yields each nested `[before, after]` pair it depends on and resumes with that pair's answer. */
type PreservedStep = Generator<readonly [unknown, unknown], boolean, boolean>

/**
 * Every element of `before` is preserved by its own element of `after` (identical ones pair up first, the rest in order),
 * and each element `after` adds has the exact shape of one served before: a feed may grow, never by a foreign slot.
 */
function* arrayPreserved(
  before: readonly unknown[],
  after: readonly unknown[],
  idsOf: IdsOf,
): PreservedStep {
  if (after.length < before.length || (before.length === 0 && after.length > 0)) return false
  const unpaired = new Map<number, number>()
  for (const b of before) {
    const id = idsOf(b).value
    unpaired.set(id, (unpaired.get(id) ?? 0) + 1)
  }
  const rest = after.filter(a => {
    const id = idsOf(a).value
    const n = unpaired.get(id) ?? 0
    if (n > 0) unpaired.set(id, n - 1)
    return n === 0
  })
  const changed = before.filter(b => {
    const id = idsOf(b).value
    const n = unpaired.get(id)!
    if (n > 0) unpaired.set(id, n - 1)
    return n > 0
  })
  const shapes = new Set(before.map(b => idsOf(b).shape))
  let paired = 0
  for (const a of rest) {
    if (paired < changed.length && (yield [changed[paired], a])) paired++
    else if (!shapes.has(idsOf(a).shape)) return false
  }
  return paired === changed.length
}

/** Scalars are equal, objects hold the same keys with every value preserved, arrays per {@link arrayPreserved}. */
function* valuePreserved(before: unknown, after: unknown, idsOf: IdsOf): PreservedStep {
  if (idsOf(before).value === idsOf(after).value) return true
  if (Array.isArray(before) && Array.isArray(after))
    return yield* arrayPreserved(before, after, idsOf)
  if (!isRecord(before) || !isRecord(after)) return false
  const keys = Object.keys(before)
  if (keys.length !== Object.keys(after).length) return false
  if (!keys.every(k => Object.hasOwn(after, k))) return false
  for (const k of keys) if (!(yield [before[k], after[k]])) return false
  return true
}

/** Drives one comparison step on an explicit stack, so no nesting exhausts the call stack. */
function drivePreserved(root: PreservedStep, idsOf: IdsOf): boolean {
  const stack: PreservedStep[] = [root]
  let answer = false
  while (stack.length > 0) {
    const step = stack.at(-1)!.next(answer)
    if (step.done) {
      answer = step.value
      stack.pop()
    } else stack.push(valuePreserved(...step.value, idsOf))
  }
  return answer
}

/** {@link valuePreserved} over two whole documents. */
function jsonPreserved(before: unknown, after: unknown): boolean {
  const idsOf = internJson([before, after])
  return drivePreserved(valuePreserved(before, after, idsOf), idsOf)
}

/**
 * c60-203906f340 / recall-3a5777b548: the replayed read was served again what it was served before. A session that ended
 * in between is answered with something else wherever its failure sits. Equal bodies alone prove no live session: each read
 * must also be served on its own ({@link readEnvelope}). Two JSON bodies compare by {@link jsonPreserved}, two non-JSON ones
 * by their text, a mixed pair never continues.
 */
export function wireResponseContinued(before: WireResponse, after: WireResponse): boolean {
  if (before.response === NOT_JSON || after.response === NOT_JSON)
    return before.response === after.response && before.responseText === after.responseText
  return jsonPreserved(before.response, after.response)
}

// ===== recall-2221ec0c12: a live page's own noise, measured by two reads before the probe =====

/** What the read was served before the probe: once, or twice (in host order) so that its own noise is measured. */
export type WireLivenessBaseline =
  | { readonly kind: 'single'; readonly before: WireResponse }
  | { readonly kind: 'repeated'; readonly first: WireResponse; readonly second: WireResponse }

/** One node of the two reads before the probe and of the read after it. */
type Triple = readonly [first: unknown, second: unknown, after: unknown]
/** A triple still to compare; `meta` = it sits in a meta field, so it is compared but holds no data. */
interface PendingNode {
  readonly at: Triple
  readonly meta: boolean
}

/** A scalar no dead session's default reads as: `true`, a finite non-zero number, a string that is not blank. */
const isDataScalar = (v: unknown): boolean =>
  v === true ||
  (typeof v === 'number' && Number.isFinite(v) && v !== 0) ||
  (typeof v === 'string' && v.trim() !== '')

/** The {@link isDataScalar} leaves below `v` outside a meta field. */
function countDataLeaves(v: unknown): number {
  let n = 0
  const stack: unknown[] = [v]
  while (stack.length > 0) {
    const at = stack.pop()
    if (typeof at !== 'object' || at === null) n += isDataScalar(at) ? 1 : 0
    else
      for (const [k, c] of Object.entries(at))
        if (Array.isArray(at) || !isMetaField(k)) stack.push(c)
  }
  return n
}

/**
 * A scalar that moves on its own: a string or a number of one type (and sign), never a default, with three pairwise distinct
 * values. A session that ended between the two first reads repeats its dead value (`Ada`, `Guest`, `Guest`), so it is
 * never noise; a flag or a `null` never is either.
 */
function isMovingScalar([v1, v2, v3]: Triple): boolean {
  if (![v1, v2, v3].every(isDataScalar) || new Set([v1, v2, v3]).size !== 3) return false
  if (typeof v1 === 'string') return typeof v2 === 'string' && typeof v3 === 'string'
  if (typeof v1 !== 'number' || typeof v2 !== 'number' || typeof v3 !== 'number') return false
  return Math.sign(v1) === Math.sign(v2) && Math.sign(v2) === Math.sign(v3)
}

/** Same-key member triples of three objects; `null` when their own-key sets differ. */
function memberTriples(v1: Obj, v2: Obj, v3: Obj): PendingNode[] | null {
  const keys = Object.keys(v1)
  for (const v of [v2, v3])
    if (Object.keys(v).length !== keys.length || !keys.every(k => Object.hasOwn(v, k))) return null
  return keys.map(k => ({ at: [v1[k], v2[k], v3[k]], meta: isMetaField(k) }))
}

/** `xs` split, in order, into the elements `matched` counts (by value id) and the rest. */
function splitMatched(
  xs: readonly unknown[],
  matched: ReadonlyMap<number, number>,
  idsOf: IdsOf,
): { readonly held: readonly unknown[]; readonly rest: readonly unknown[] } {
  const left = new Map(matched)
  const held: unknown[] = []
  const rest: unknown[] = []
  for (const x of xs) {
    const id = idsOf(x).value
    const n = left.get(id) ?? 0
    if (n > 0) left.set(id, n - 1)
    ;(n > 0 ? held : rest).push(x)
  }
  return { held, rest }
}

/**
 * Element triples of three arrays: elements all three hold pair up first, the rest in order. The arrays only grow, never
 * from empty, each added element has the exact shape of a first-read one, and what the second read added is preserved by
 * the third ({@link arrayPreserved}). `null` when any of that fails.
 */
function elementTriples(
  v1: readonly unknown[],
  v2: readonly unknown[],
  v3: readonly unknown[],
  idsOf: IdsOf,
): PendingNode[] | null {
  if (v2.length < v1.length || v3.length < v2.length) return null
  if (v1.length === 0 && v3.length > 0) return null
  const countOf = (xs: readonly unknown[]): Map<number, number> => {
    const counts = new Map<number, number>()
    for (const x of xs) counts.set(idsOf(x).value, (counts.get(idsOf(x).value) ?? 0) + 1)
    return counts
  }
  const [c1, c2, c3] = [countOf(v1), countOf(v2), countOf(v3)]
  const matched = new Map(
    [...c1].map(([id, n]) => [id, Math.min(n, c2.get(id) ?? 0, c3.get(id) ?? 0)] as const),
  )
  const { held, rest: rest1 } = splitMatched(v1, matched, idsOf)
  const { rest: rest2 } = splitMatched(v2, matched, idsOf)
  const { rest: rest3 } = splitMatched(v3, matched, idsOf)
  const [added2, added3] = [rest2.slice(rest1.length), rest3.slice(rest1.length)]
  const shapes = new Set(v1.map(x => idsOf(x).shape))
  if (![...added2, ...added3].every(x => shapes.has(idsOf(x).shape))) return null
  if (added2.length > 0 && !drivePreserved(arrayPreserved(added2, added3, idsOf), idsOf))
    return null
  return [
    ...held.map((x): PendingNode => ({ at: [x, x, x], meta: false })),
    ...rest1.map((x, i): PendingNode => ({ at: [x, rest2[i], rest3[i]], meta: false })),
  ]
}

/**
 * Every node the first two reads agree on is preserved by the third ({@link valuePreserved}); where they differ, objects hold
 * the same keys, arrays pair by {@link elementTriples}, and a leaf is a {@link isMovingScalar}. A page that moved must also
 * hold one stable data leaf: an answer that is all noise names no session.
 */
function jsonPreservedBeyondNoise(first: unknown, second: unknown, after: unknown): boolean {
  const idsOf = internJson([first, second, after])
  const preserved = (x: unknown, y: unknown) => drivePreserved(valuePreserved(x, y, idsOf), idsOf)
  if (idsOf(first).value === idsOf(second).value) return preserved(second, after)
  let stableDataLeaves = 0
  const stack: PendingNode[] = [{ at: [first, second, after], meta: false }]
  while (stack.length > 0) {
    const { at, meta } = stack.pop()!
    const [v1, v2, v3] = at
    if (idsOf(v1).value === idsOf(v2).value) {
      if (!preserved(v2, v3)) return false
      if (!meta) stableDataLeaves += countDataLeaves(v1)
      continue
    }
    let children: PendingNode[] | null
    if (Array.isArray(v1) && Array.isArray(v2) && Array.isArray(v3))
      children = elementTriples(v1, v2, v3, idsOf)
    else if (isRecord(v1) && isRecord(v2) && isRecord(v3)) children = memberTriples(v1, v2, v3)
    else children = isMovingScalar(at) ? [] : null
    if (children === null) return false
    for (const c of children) stack.push(meta ? { ...c, meta } : c)
  }
  return stableDataLeaves >= 1
}

/**
 * The replayed read was served again what `baseline` shows it is served. A `single` read before the probe measures no noise
 * ({@link wireResponseContinued}); with `repeated` ones, three JSON bodies compare by {@link jsonPreservedBeyondNoise}, three
 * non-JSON ones by their text, and a mixed triple never continues.
 */
export function wireResponseContinuedFrom(
  baseline: WireLivenessBaseline,
  after: WireResponse,
): boolean {
  switch (baseline.kind) {
    case 'single':
      return wireResponseContinued(baseline.before, after)
    case 'repeated': {
      const { first, second } = baseline
      if ([first, second, after].some(r => r.response === NOT_JSON))
        return wireResponseContinued(first, second) && wireResponseContinued(second, after)
      return jsonPreservedBeyondNoise(first.response, second.response, after.response)
    }
    default:
      return assertNever(baseline)
  }
}
