/**
 * Pure `k2` support for the `protocol-state` liveness controls: whether one read replayed around the probe was served again
 * what it was served before (sync, zero-I/O, no field names, no regexes, no depth ceiling).
 *
 * Every value served before the probe must repeat after it, in each read before it. A value that moves on its own (a clock, a
 * request id, a countdown) is never set aside as noise: the same slot may also depend on the session (a per-caller quota,
 * a status line naming the viewer and the time), so its next value cannot tell a live session from an ended one.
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

/** Drives {@link valuePreserved} on an explicit stack, so no nesting exhausts the call stack. */
function jsonPreserved(before: unknown, after: unknown): boolean {
  const idsOf = internJson([before, after])
  const stack: PreservedStep[] = [valuePreserved(before, after, idsOf)]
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

/** What the read was served before the probe: once, or twice (in host order). */
export type WireLivenessBaseline =
  | { readonly kind: 'single'; readonly before: WireResponse }
  | { readonly kind: 'repeated'; readonly first: WireResponse; readonly second: WireResponse }

/**
 * The replayed read was served again everything `baseline` shows it was served ({@link wireResponseContinued}). A second read
 * before the probe is one more answer to repeat: it never excuses a value that differs from the first one.
 */
export function wireResponseContinuedFrom(
  baseline: WireLivenessBaseline,
  after: WireResponse,
): boolean {
  switch (baseline.kind) {
    case 'single':
      return wireResponseContinued(baseline.before, after)
    case 'repeated':
      return (
        wireResponseContinued(baseline.first, after) &&
        wireResponseContinued(baseline.second, after)
      )
    default:
      return assertNever(baseline)
  }
}
