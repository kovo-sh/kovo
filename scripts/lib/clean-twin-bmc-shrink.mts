/**
 * Clean-twin-preserving deterministic shrinker of the bounded model checker (pure: no I/O, randomness or clock).
 *
 * A candidate replaces the current witness only when it is strictly smaller under one lexicographic measure AND
 *  - its own wire facts still oblige the kernel to reject it (`isCleanTwin`, recomputed on the candidate): a drop that
 *    turns the false positive into a real true positive is never taken;
 *  - the guard that owes the rejection is still the initial trace's `guard`: a witness never drifts to another guard, so
 *    its corpus pin (and a known-live pin's match) names the seam the enumerated cell really broke; and
 *  - the kernel still confirms it.
 * Minimality is therefore relative to that one guard. Every candidate is deep-frozen before the family reads it, so
 * neither `isCleanTwin` nor `evaluate` can write to a trace that later candidates share structure with.
 * The measure strictly decreases, so the passes reach a fixed point: a pass resumes where its last drop landed instead of
 * restarting, and the rounds repeat until one whole round drops nothing, so no early candidate is missed. The final
 * witness is replayed twice from fresh kernels; two different verdicts throw.
 */
import type { RawFactExchangeInput } from '../../src/server/kernel/fact-graph/types.ts'
import type {
  BmcFamilyFact,
  BmcFamilySpec,
  BmcVerdict,
  BoundedTrace,
  CleanTwinExpectation,
} from './clean-twin-bmc.mts'

export interface BmcShrunkWitness<TFact extends BmcFamilyFact = BmcFamilyFact> {
  readonly family: TFact['family']
  readonly trace: BoundedTrace<TFact>
  readonly expectedCleanTwin: Extract<CleanTwinExpectation, { readonly mustReject: true }>
  readonly verdict: Extract<BmcVerdict, { readonly confirmed: true }>
  readonly replayVerified: true
}

/** Freeze `v` and everything it reaches, in place. */
export function deepFreeze<T>(v: T): T {
  if (v !== null && typeof v === 'object' && !Object.isFrozen(v)) {
    Object.freeze(v)
    for (const x of Object.values(v)) deepFreeze(x)
  }
  return v
}

type Headers = Readonly<Record<string, string>>
type HeaderPlane = 'requestHeaders' | 'responseHeaders'
type BodyPlane = 'requestBody' | 'responseBody'
const HEADER_PLANES: readonly HeaderPlane[] = ['requestHeaders', 'responseHeaders']
const BODY_PLANES: readonly BodyPlane[] = ['requestBody', 'responseBody']
/** Statuses that say the same thing on the wire, lowest first. A status outside both families is never rewritten. */
const STATUS_FAMILIES: readonly (readonly number[])[] = [
  [301, 302, 303, 307, 308],
  [401, 403],
]

const isRec = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)
const isCookie = (name: string): boolean => name.toLowerCase() === 'cookie'
const cookiePairs = (value: string): string[] =>
  value
    .split(';')
    .map(p => p.trim())
    .filter(p => p !== '')
const statusFamily = (status: number | null | undefined): readonly number[] =>
  STATUS_FAMILIES.find(f => f.some(s => s === status)) ?? []
const canonicalId = (index: number): string => `x${index + 1}`

/**
 * Key-sorted canonical JSON of a trace (or verdict), at any depth: a DB bracket's cells nest below the kernel codec's
 * depth ceiling (`stableCanonicalJson`), and a trace is the harness's own finite plain data. Same bytes where both apply.
 */
export function canonicalJsonOf(value: unknown): string {
  return canonicalJson(value, canonicalJsonOf)
}
/** One level of the canonical JSON of `value`, each member rendered by `member`. */
function canonicalJson(value: unknown, member: (v: unknown) => string): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value) ?? 'null'
  if (Array.isArray(value)) return `[${value.map(member).join(',')}]`
  const members = Object.entries(value)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
  return `{${members.map(([k, v]) => `${JSON.stringify(k)}:${member(v)}`).join(',')}}`
}
/**
 * `canonicalJsonOf` remembering every object it rendered. Sound over one shrink only: its candidates are never written to
 * and share every part a pass did not rebuild, so a candidate costs its changed parts alone.
 */
function cachedCanonicalJson(): (value: unknown) => string {
  const seen = new WeakMap<object, string>()
  const render = (value: unknown): string => {
    if (value === null || typeof value !== 'object') return canonicalJson(value, render)
    const known = seen.get(value)
    if (known !== undefined) return known
    const text = canonicalJson(value, render)
    seen.set(value, text)
    return text
  }
  return render
}

/** `[exchanges, arms, headers + cookies, non-canonical ids, non-canonical statuses, body bytes]`; ties: canonical JSON. */
type Measure = readonly number[]
function measureOf(t: BoundedTrace): Measure {
  let [headers, ids, statuses, bytes] = [0, 0, 0, 0]
  for (const [i, ex] of t.exchanges.entries()) {
    for (const plane of HEADER_PLANES)
      for (const [name, value] of Object.entries(ex[plane] ?? {}))
        headers += isCookie(name) ? cookiePairs(value).length : 1
    if (ex.exchangeId !== canonicalId(i)) ids++
    statuses += Math.max(0, statusFamily(ex.status).indexOf(ex.status ?? 0))
    for (const plane of BODY_PLANES) bytes += Buffer.byteLength(ex[plane] ?? '')
  }
  return [t.exchanges.length, Object.keys(t.arms).length, headers, ids, statuses, bytes]
}

const withExchange = <F extends BmcFamilyFact>(
  t: BoundedTrace<F>,
  index: number,
  patch: Partial<RawFactExchangeInput>,
): BoundedTrace<F> => ({
  ...t,
  exchanges: t.exchanges.map((ex, i) => (i === index ? { ...ex, ...patch } : ex)),
})

/** ddmin complements: every contiguous chunk of n/2, n/4, ..., 1 exchanges removed, with the arms that cited them. */
function* dropExchanges<F extends BmcFamilyFact>(t: BoundedTrace<F>): Generator<BoundedTrace<F>> {
  const n = t.exchanges.length
  for (let size = Math.floor(n / 2); size >= 1; size = Math.floor(size / 2))
    for (let from = 0; from < n; from += size) {
      const exchanges = t.exchanges.filter((_, i) => i < from || i >= from + size)
      const gone = new Set(t.exchanges.slice(from, from + size).map(ex => ex.exchangeId))
      const arms = Object.fromEntries(Object.entries(t.arms).filter(([, id]) => !gone.has(id)))
      yield { ...t, exchanges, arms }
    }
}

function* pruneArms<F extends BmcFamilyFact>(t: BoundedTrace<F>): Generator<BoundedTrace<F>> {
  for (const role of Object.keys(t.arms).sort())
    yield { ...t, arms: Object.fromEntries(Object.entries(t.arms).filter(([r]) => r !== role)) }
}

/**
 * The headers / cookies the broker sealed as credential atoms of this exchange: a header and its custody atom are one
 * host fact, so the shrinker never drops the header alone (that would forge a scrubbed credential).
 */
function custodiedCarriers(ex: RawFactExchangeInput): ReadonlySet<string> {
  const plane = ex.wireAuthCustody
  const atoms = plane?.kind === 'projected' ? plane.custody.wireCredentialAtoms : []
  return new Set(atoms.map(a => `${a.carrier}:${a.name}`))
}

/** One header name dropped from every exchange at once: arms are compared header by header, so one arm alone cannot. */
function* pruneSharedHeaders<F extends BmcFamilyFact>(
  t: BoundedTrace<F>,
): Generator<BoundedTrace<F>> {
  for (const plane of HEADER_PLANES) {
    const names = new Set(t.exchanges.flatMap(ex => Object.keys(ex[plane] ?? {})))
    for (const name of [...names].sort()) {
      if (t.exchanges.some(ex => custodiedCarriers(ex).has(`header:${name.toLowerCase()}`)))
        continue
      if (isCookie(name)) continue
      const exchanges = t.exchanges.map(ex => ({
        ...ex,
        [plane]: Object.fromEntries(Object.entries(ex[plane] ?? {}).filter(([k]) => k !== name)),
      }))
      yield { ...t, exchanges }
    }
  }
}

function* pruneHeadersAndCookies<F extends BmcFamilyFact>(
  t: BoundedTrace<F>,
): Generator<BoundedTrace<F>> {
  for (const [i, ex] of t.exchanges.entries()) {
    const custodied = custodiedCarriers(ex)
    for (const plane of HEADER_PLANES) {
      const headers: Headers = ex[plane] ?? {}
      const without = (name: string): Headers =>
        Object.fromEntries(Object.entries(headers).filter(([k]) => k !== name))
      for (const name of Object.keys(headers).sort()) {
        if (!isCookie(name)) {
          if (!custodied.has(`header:${name.toLowerCase()}`))
            yield withExchange(t, i, { [plane]: without(name) })
          continue
        }
        const pairs = cookiePairs(headers[name]!)
        for (const pair of [...pairs].sort()) {
          if (custodied.has(`cookie:${pair.split('=')[0]!}`)) continue
          const rest = pairs.filter(p => p !== pair)
          const next = rest.length === 0 ? without(name) : { ...headers, [name]: rest.join('; ') }
          yield withExchange(t, i, { [plane]: next })
        }
      }
    }
  }
}

/** One one-to-one rename to `x1, x2, ...` in host order (hosts, tokens and minted values are never touched). */
function* canonicalizeIds<F extends BmcFamilyFact>(t: BoundedTrace<F>): Generator<BoundedTrace<F>> {
  const names = new Map(t.exchanges.map((ex, i) => [ex.exchangeId, canonicalId(i)]))
  // Two exchanges under one id is an ambiguity the witness may rest on: never renamed apart.
  if (names.size !== t.exchanges.length) return
  const arms = Object.entries(t.arms)
  if (arms.some(([, id]) => !names.has(id))) return
  yield {
    ...t,
    exchanges: t.exchanges.map(ex => ({ ...ex, exchangeId: names.get(ex.exchangeId)! })),
    arms: Object.fromEntries(arms.map(([role, id]) => [role, names.get(id)!])),
  }
}

function* simplifyStatus<F extends BmcFamilyFact>(t: BoundedTrace<F>): Generator<BoundedTrace<F>> {
  for (const [i, ex] of t.exchanges.entries())
    for (const status of statusFamily(ex.status)) {
      if (status === ex.status) break
      yield withExchange(t, i, { status })
    }
}

/** Every copy of `v` with one object key removed, at any depth, in sorted key order. */
function* withoutOneKey(v: unknown): Generator<unknown> {
  if (Array.isArray(v)) {
    for (const [i, x] of v.entries()) for (const next of withoutOneKey(x)) yield v.with(i, next)
    return
  }
  if (!isRec(v)) return
  for (const key of Object.keys(v).sort()) {
    yield Object.fromEntries(Object.entries(v).filter(([k]) => k !== key))
    for (const next of withoutOneKey(v[key])) yield { ...v, [key]: next }
  }
}
function parsedBody(text: string | null | undefined): unknown {
  if (typeof text !== 'string') return undefined
  try {
    return JSON.parse(text)
  } catch {
    return undefined // not a JSON body: it has no keys to drop
  }
}
function* simplifyBody<F extends BmcFamilyFact>(t: BoundedTrace<F>): Generator<BoundedTrace<F>> {
  for (const [i, ex] of t.exchanges.entries())
    for (const plane of BODY_PLANES)
      for (const next of withoutOneKey(parsedBody(ex[plane])))
        yield withExchange(t, i, { [plane]: JSON.stringify(next) })
}

type Pass = <F extends BmcFamilyFact>(t: BoundedTrace<F>) => Iterable<BoundedTrace<F>>
const PASSES: readonly Pass[] = [
  dropExchanges,
  pruneArms,
  pruneSharedHeaders,
  pruneHeadersAndCookies,
  canonicalizeIds,
  simplifyStatus,
  simplifyBody,
]

/** Shrink a confirming clean twin to a 1-minimal witness of the same false positive, on the same guard (module doc). */
export function shrinkBmcWitness<TFact extends BmcFamilyFact>(
  spec: BmcFamilySpec<unknown, TFact>,
  initial: BoundedTrace<TFact>,
): BmcShrunkWitness<TFact> {
  const owed = spec.isCleanTwin(deepFreeze(initial))
  if (!owed.mustReject) throw new Error(`bmc shrink: ${spec.id}: not a confirming clean twin`)
  const jsonOf = cachedCanonicalJson()
  const memo = new Map<string, boolean>()
  const holds = (t: BoundedTrace<TFact>): boolean => {
    const key = jsonOf(t)
    const known = memo.get(key)
    if (known !== undefined) return known
    const e = spec.isCleanTwin(deepFreeze(t))
    const ok = e.mustReject && e.guard === owed.guard && spec.evaluate(t).confirmed
    memo.set(key, ok)
    return ok
  }
  if (!holds(initial)) throw new Error(`bmc shrink: ${spec.id}: not a confirming clean twin`)
  let cur = initial
  let size = measureOf(cur)
  const smaller = (cand: BoundedTrace<TFact>, measure: Measure): boolean => {
    for (const [i, x] of measure.entries()) if (x !== size[i]) return x < size[i]!
    return jsonOf(cand) < jsonOf(cur)
  }
  /** Take the first candidate of `pass`, from index `from` on, that is smaller and still holds; its index (else `null`). */
  const step = (pass: Pass, from: number): number | null => {
    let index = -1
    for (const cand of pass(cur)) {
      if (++index < from) continue
      const measure = measureOf(cand)
      if (!smaller(cand, measure) || !holds(cand)) continue
      ;[cur, size] = [cand, measure]
      return index
    }
    return null
  }
  for (let progress = true; progress;) {
    progress = false
    for (const pass of PASSES)
      for (let at = step(pass, 0); at !== null; at = step(pass, at)) progress = true
  }
  const expectedCleanTwin = spec.isCleanTwin(cur)
  const [verdict, replay] = [spec.evaluate(cur), spec.evaluate(cur)]
  if (canonicalJsonOf(verdict) !== canonicalJsonOf(replay))
    throw new Error(`bmc shrink: ${spec.id}: the witness's verdict is nondeterministic`)
  if (!expectedCleanTwin.mustReject || !verdict.confirmed)
    throw new Error(`bmc shrink: ${spec.id}: the final witness no longer holds`)
  return { family: spec.id, trace: cur, expectedCleanTwin, verdict, replayVerified: true }
}
