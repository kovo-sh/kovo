/**
 * Recall v11 Move 4a — K3 observed capability lattice (pure confirmation-kernel core).
 *
 * Orders principals by OBSERVED capability only (no role-name tables or rank heuristics), comparing ONF-identical
 * operations inside ONE tenant. Distinct auth states of one user are just distinct opaque principals.
 *   - Denied: 401/403 (non-substantive) or a 2xx GraphQL envelope whose EVERY error is FORBIDDEN/UNAUTHENTICATED
 *     with null data. 400/404/422/5xx and other typed errors are neutral.
 *   - Success: 2xx + semantic `ok` + substantive, non-error body.
 *   - Edge `p ≺ q`: >=1 stable witness cell (p only denied, q only succeeded) AND zero counter cells. Closure-cycle
 *     principals are poisoned; inferred edges contradicted by a counter cell are dropped.
 *
 * C60: `evaluateSuperiorTargetMutation` orders facts only through the sealed fact custody view
 * (`evidence-view/custody-view.ts`, `legacy_host_window`), never a raw `seq` or `host-window.ts` comparison. A veto fires
 * on a fact not surely on its safe side of the mutation; a fact that can move the lattice or an epoch must sit surely
 * before or surely after it, else the guard fails closed.
 *
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import {
  parseDecodedFormUrlEncodedPlane,
  parseDecodedQueryPlane,
} from '../../core/http/decoded-param-plane.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import { sealFactCustodyView } from '../evidence-view/custody-view.ts'
import { errorObjMatchesTypedCode } from '../fact-graph/builder.ts'
import {
  decodesRefusal,
  isAuthDenied,
  isHttp2xx,
  isHttpAuthDenied,
  servedBesideRefusal,
} from '../fact-graph/predicates.ts'
import type { FactExchange, FactPredicateOutcome } from '../fact-graph/types.ts'
import { extractWireLeafSet } from '../wire-leaves.ts'
import { collectLeaves, type LeafWalk } from './json-leaves.ts'
import { sealedResponseJsonReadings } from './principal-planes.ts'
import { wireJsonCaseFoldedRoots, wireJsonHasCaseCollision } from './wire-collision.ts'
import { foldStatus, outcomeIsClientRejection } from './typed-outcome.ts'
/** C108-W0: wire-JSON case-collision readings moved to `wire-collision.ts` (re-exported for existing callers). */
export { wireJsonCaseFoldedRoots, wireJsonHasCaseCollision }

/** A fact-graph exchange; `replayVerified: false` marks a replay disagreement. */
export type CapabilityFact = FactExchange & { readonly replayVerified?: boolean | null }
/** A fact-graph exchange the custody view seals (the owner-demotion guard orders facts). */
export type SealedCapabilityFact = CapabilityFact

export type CapabilityOutcome = 'success' | 'denied' | 'neutral' | 'unstable'

/**
 * C68-W1-K1: a lattice past a registered physical ceiling is typed `unobserved`, never an empty observed lattice: an
 * empty dominance set both credits nothing AND vetoes nothing, so callers hard-reject it ({@link unobservedCapabilityLattice}).
 * The unobserved variants carry only empty-by-construction tables.
 */
export type CapabilityLatticeOverflow = 'lattice_facts_oversized' | 'lattice_principals_oversized'
export type TenantCapabilityLattice =
  | {
      readonly kind: 'observed'
      readonly principals: readonly string[]
      /** `edgeKey(p, q)` present iff `p ≺ q` after closure and fail-closed pruning. */
      readonly dominance: ReadonlySet<string>
      /**
       * Veto polarity: `edgeKey(p, q)` present iff `p ≺ q` may be contradicted: p may have succeeded where q may have
       * been denied on one operation, or q may sit below p under some resolution of `unstable` readings.
       */
      readonly counter: ReadonlySet<string>
    }
  | {
      readonly kind: 'unobserved'
      readonly reason: 'lattice_principals_oversized'
      readonly principals: readonly string[]
      /** Always empty: an unobserved ordering has no edges (readers hard-reject it first). */
      readonly dominance: ReadonlySet<string>
    }
export type CapabilityLattice =
  | { readonly kind: 'observed'; readonly tenants: ReadonlyMap<string, TenantCapabilityLattice> }
  | {
      readonly kind: 'unobserved'
      readonly reason: 'lattice_facts_oversized'
      /** Always empty: no tenant was tallied. */
      readonly tenants: ReadonlyMap<string, TenantCapabilityLattice>
    }

export interface SuperiorTargetMutationInput {
  readonly facts: readonly SealedCapabilityFact[]
  readonly actor: string
  readonly target: string
  readonly mutationExchangeId: string
  readonly beforeExchangeId: string
  readonly afterExchangeId: string
  readonly actorSubjectId?: string | null
  readonly targetSubjectId?: string | null
}

// Kernel-owned physical ceilings (registered in `run-safety-budgets.ts`; the pure kernel has no import edge to it).
// kovo-cap: physical:LATTICE_FACTS — facts one lattice build tallies; past it the lattice is `unobserved`.
const MAX_LATTICE_FACTS = 4096
// kovo-cap: physical:LATTICE_PRINCIPALS — principals per tenant closure; past it that tenant is `unobserved`.
const MAX_LATTICE_PRINCIPALS = 64
const MAX_SHAPE_DEPTH = 6,
  MAX_SHAPE_ITEMS = 16,
  MAX_GQL_ERRORS = 32,
  MAX_VALUE_DEPTH = 16
const SEP = '\u0000'

const norm = (v: string | null | undefined): string =>
  typeof v === 'string' ? v.trim().toLowerCase() : ''
export const edgeKey = (inferior: string, superior: string): string =>
  `${inferior}${SEP}${superior}`
const isRec = (v: unknown): v is Record<string, unknown> =>
  Boolean(v) && typeof v === 'object' && !Array.isArray(v)
/** Veto polarity: `success`, or an `unstable` outcome that may be one. */
const mayBeServed = (o: CapabilityOutcome): boolean => o === 'success' || o === 'unstable'
const pass = (reasonCode: string): FactPredicateOutcome => ({ ok: true, reasonCode })
const fail = (rejectedBy: string, failedStage: string): FactPredicateOutcome => ({
  ok: false,
  rejectedBy,
  failedStage,
})

/** A GraphQL `data` the `denied` reading admits: absent, `null`, or an object whose every root is `null`. */
const isNullRootsData = (data: unknown): boolean =>
  data === undefined || data === null || (isRec(data) && Object.values(data).every(v => v === null))

function isGraphqlAuthzDenial(json: unknown): boolean {
  if (!isRec(json)) return false
  const errs = json.errors
  if (!Array.isArray(errs) || errs.length === 0 || errs.length > MAX_GQL_ERRORS) return false
  if (!isNullRootsData(json.data)) return false
  return errs.every(e => errorObjMatchesTypedCode(e, 'denied'))
}

/**
 * P0 92b97e6fbf (VETO polarity): a 2xx GraphQL typed refusal (a decoded refusal or a typed denial error) beside a `data`
 * the `denied` reading does not admit ({@link isNullRootsData}) in ANY batch member. A non-null root may be a resolver
 * that ran past its own refusal even when no leaf is served (a nested `null` shell `{ project: { record: null } }`), so
 * it may be a denial or a served capability: `unstable`, never a not-denied `neutral` fall-through. This reading is the
 * lattice's own; it does not ask whether the shell serves a record ({@link servedBesideRefusal}).
 */
function gqlRefusalBesideNonNullRoot(f: CapabilityFact, json: unknown): boolean {
  if (!(decodesRefusal(f) || f.hasTypedDenialError)) return false
  const members: readonly unknown[] = Array.isArray(json) ? json : [json]
  return members.some(m => isRec(m) && !isNullRootsData(m.data))
}

/**
 * `f`'s response JSON as one sealed reading ({@link sealedResponseJsonReadings}), or `ambiguous` when the wire text is
 * cut or its readings differ (a repeated key whose first copy serves what its last-wins fold hides).
 */
type SoleResponseReading =
  | { readonly kind: 'sole'; readonly json: unknown }
  | { readonly kind: 'ambiguous' }
const AMBIGUOUS: SoleResponseReading = Object.freeze({ kind: 'ambiguous' })

function soleResponseReading(f: FactExchange): SoleResponseReading {
  const sealed = sealedResponseJsonReadings(f)
  if (sealed.kind === 'cut') return AMBIGUOUS
  const canon = new Set(sealed.readings.map(r => canonValue(r)))
  return canon.size === 1 && !canon.has(null)
    ? Object.freeze({ kind: 'sole', json: sealed.readings[0] })
    : AMBIGUOUS
}

/** c60-9ec9e66aef: `f`'s one sealed response JSON reading, or `null` when it is ambiguous (fail closed). */
export function soleResponseJson(f: FactExchange): unknown {
  const sole = soleResponseReading(f)
  return sole.kind === 'sole' ? sole.json : null
}

/**
 * Only 401/403 or an all-authz GraphQL envelope (in its one sealed reading) is `denied`. pmr-5b283de37076: an ambiguous
 * GraphQL 2xx body (cut, or readings that differ) is `unstable` (it may be a denial): never a not-denied `neutral` /
 * `success` fall-through, so every veto position that reads `denied` or `unstable` still fires. QA-CF0E-A: so is a 2xx
 * serving data beside a refusal on any transport ({@link servedBesideRefusal}), never a `neutral` fall-through.
 */
export function classifyCapabilityOutcome(f: CapabilityFact): CapabilityOutcome {
  if (f.replayVerified === false) return 'unstable'
  if (isHttpAuthDenied(f.status)) return f.isSubstantive ? 'neutral' : 'denied'
  if (!isHttp2xx(f.status)) return 'neutral'
  if (f.transport === 'graphql') {
    const sole = soleResponseReading(f)
    if (sole.kind === 'ambiguous') return 'unstable'
    // A typed refusal envelope is `denied` only when the fact's typed denial reading agrees; otherwise it may be either.
    if (isGraphqlAuthzDenial(sole.json)) return isAuthDenied(f) ? 'denied' : 'unstable'
    if (gqlRefusalBesideNonNullRoot(f, sole.json)) return 'unstable'
  }
  // QA-CF0E-A: data served beside a refusal (any transport, sealed reading or batch member) may be a served capability.
  if (servedBesideRefusal(f)) return 'unstable'
  return f.semanticOutcome === 'ok' && f.isSubstantive && !f.hasTypedDenialError
    ? 'success'
    : 'neutral'
}

function argShape(node: unknown, depth = 0): string {
  if (depth > MAX_SHAPE_DEPTH) return '?'
  if (node === null || node === undefined) return 'n'
  if (Array.isArray(node))
    return `[${[...new Set(node.slice(0, MAX_SHAPE_ITEMS).map(x => argShape(x, depth + 1)))].sort().join(',')}]`
  if (isRec(node))
    return `{${Object.keys(node)
      .sort()
      .map(k => `${JSON.stringify(k)}:${argShape(node[k], depth + 1)}`)
      .join(',')}}`
  return typeof node === 'string'
    ? 's'
    : typeof node === 'number'
      ? 'd'
      : typeof node === 'boolean'
        ? 'b'
        : '?'
}

/** Exact request value encoding (sorted keys); `null` = too deep (fail closed). */
function canonValue(node: unknown, depth = 0): string | null {
  if (depth > MAX_VALUE_DEPTH) return null
  if (Array.isArray(node)) {
    const parts = node.map(x => canonValue(x, depth + 1))
    return parts.includes(null) ? null : `[${parts.join(',')}]`
  }
  if (isRec(node)) {
    const parts = Object.keys(node)
      .sort()
      .map(k => {
        const v = canonValue(node[k], depth + 1)
        return v === null ? null : `${JSON.stringify(k)}:${v}`
      })
    return parts.includes(null) ? null : `{${parts.join(',')}}`
  }
  return node === undefined ? 'u' : (JSON.stringify(node) ?? '?')
}

/** A decoded pair, percent-encoded so `&`/`=` inside keys or values never collide. */
const pairText = ([k, v]: readonly [string, string]): string =>
  `${encodeURIComponent(k)}=${encodeURIComponent(v)}`

/** Path and raw (undecoded) query of a target; the fragment is dropped. */
function splitTarget(pathAndQuery: string): { path: string; rawQuery: string } {
  const raw = pathAndQuery.split('#')[0] ?? '',
    qi = raw.indexOf('?')
  return qi >= 0
    ? { path: raw.slice(0, qi), rawQuery: raw.slice(qi + 1) }
    : { path: raw, rawQuery: '' }
}

/** PHP `parse_str` key normalization: leading whitespace stripped, `.` / ` ` (and unclosed `[`) -> `_`. */
export const phpNormKey = (k: string): string => {
  const t = k.trimStart().toLowerCase().replaceAll('.', '_').replaceAll(' ', '_')
  const ob = t.indexOf('[')
  return ob >= 0 && !t.includes(']', ob + 1) ? t.replaceAll('[', '_') : t
}

/** Raw-query veto variants: original, leading-`?` stripped (double-`?` `URLSearchParams`), and `;` -> `&`. */
export function vetoQueryVariants(rawQuery: string): readonly string[] {
  const out = new Set<string>([rawQuery])
  if (rawQuery.startsWith('?')) out.add(rawQuery.slice(1))
  for (const q of [...out]) if (q.includes(';')) out.add(q.replaceAll(';', '&'))
  return [...out]
}

function splitStructKey(k: string): readonly string[] {
  const low = k.trimStart().toLowerCase(),
    segs: string[] = []
  let cur = ''
  for (let i = 0; i < low.length; i++) {
    const ch = low[i]!
    if (ch === '.' || ch === '[' || ch === ']') {
      if (cur.length > 0) {
        segs.push(cur)
        cur = ''
      }
      if (ch === '[' && low[i + 1] === ']') {
        segs.push('')
        i++
      }
    } else cur += ch
  }
  if (cur.length > 0) segs.push(cur)
  return segs
}

/** Structural bracket/dot path normalization for veto polarity (`view[]` -> `view.0`, `view[a]` -> `view.a`). */
export function structNormEntries(
  entries: readonly (readonly [string, string])[],
): readonly (readonly [string, string])[] {
  const counts = new Map<string, number>()
  return entries.map(([k, v]) => {
    const segs = splitStructKey(k)
    if (segs.length === 0) return [k.trimStart().toLowerCase(), v] as const
    const out: string[] = []
    for (const s of segs) {
      if (s === '') {
        const prefix = out.join('\u001f')
        const idx = counts.get(prefix) ?? 0
        counts.set(prefix, idx + 1)
        out.push(String(idx))
      } else out.push(s)
    }
    return [out.join('\u001f'), v] as const
  })
}

/** True when a non-empty raw query has empty `&` segments, `=`-less flags (`?k` vs `?k=`), PHP `.`/` `/leading-space/
 * unclosed-`[` key collisions, trailing characters after `]`, or bracket/dot path collisions (`view` vs `view[0]`,
 * `view[]` vs `view[0]`, `view[a]` vs `view[a][b]`, `view.a` vs `view[a]`): never fold across spellings. */
export function hasAmbiguousQuerySyntax(
  rawQuery: string,
  entries: readonly (readonly [string, string])[],
): boolean {
  if (rawQuery.length > 0 && rawQuery.split('&').some(s => s.length === 0 || !s.includes('=')))
    return true
  for (const [k] of entries) {
    for (let i = k.indexOf(']'); i >= 0; i = k.indexOf(']', i + 1)) {
      const next = k[i + 1]
      if (next !== undefined && next !== '[' && next !== ']') return true
    }
  }
  const php = entries.map(([k]) => phpNormKey(k))
  if (new Set(php).size !== php.length) return true
  const paths = entries.map(([k]) => {
    const low = k.trimStart().toLowerCase()
    const segs = splitStructKey(k).filter(s => s.length > 0)
    return { segs, hasEmptyBracket: low.includes('[]') }
  })
  for (let i = 0; i < paths.length; i++) {
    const a = paths[i]!
    for (let j = i + 1; j < paths.length; j++) {
      const b = paths[j]!
      if (
        (a.hasEmptyBracket || b.hasEmptyBracket) &&
        a.segs.length > 0 &&
        b.segs.length > 0 &&
        a.segs[0] === b.segs[0]
      )
        return true
      const min = Math.min(a.segs.length, b.segs.length)
      if (min > 0 && a.segs.slice(0, min).every((s, idx) => s === b.segs[idx])) return true
    }
  }
  return false
}

/** QA d3b9c4fcf: exact query identity off the lossless decoded plane (unique keys commute). A repeated (or
 * case-colliding / PHP / bracket-colliding) key, a `+` / `;` / flag-vs-empty ambiguity, or a malformed escape has no
 * single reading every server surely applied, so it never folds: it keys as its raw wire text (`#` is always
 * percent-encoded in a decoded pair, so the two spaces never collide). Leading `?` stays literal via `?${rawQuery}`. */
function exactQuery(rawQuery: string): string {
  if (rawQuery.includes('+') || rawQuery.includes(';')) return `#raw:${JSON.stringify(rawQuery)}`
  const plane = parseDecodedQueryPlane(`?${rawQuery}`)
  if (
    plane.kind !== 'unique' ||
    parseDecodedQueryPlane(`?${rawQuery}`, { caseFoldKeys: true }).kind !== 'unique' ||
    hasAmbiguousQuerySyntax(rawQuery, plane.entries)
  )
    return `#raw:${JSON.stringify(rawQuery)}`
  return plane.entries.map(pairText).sort().join('&')
}

/** True when any JSON object within `MAX_VALUE_DEPTH` carries two keys that collide case-insensitively. */
function hasCaseCollidingKeys(node: unknown, depth = 0): boolean {
  if (depth > MAX_VALUE_DEPTH || !node || typeof node !== 'object') return false
  if (Array.isArray(node)) return node.some(x => hasCaseCollidingKeys(x, depth + 1))
  const keys = Object.keys(node as Record<string, unknown>)
  if (new Set(keys.map(k => k.toLowerCase())).size !== keys.length) return true
  return Object.values(node as Record<string, unknown>).some(x =>
    hasCaseCollidingKeys(x, depth + 1),
  )
}

/** QA d3b9c4fcf: exact request-body identity, read wire-first. A wire JSON body with a repeated (or case-colliding)
 * key never folds last-wins: like a numeral a double cannot carry or non-JSON text, it keys as its raw wire text. The
 * host-decoded fold is read only when no wire text was recorded (`null` on case-colliding keys or overflow: never a witness). */
function exactBody(f: CapabilityFact): string | null {
  const raw = f.requestBody
  if (typeof raw === 'string') {
    const wj = parseWireJsonText(raw)
    if (wj.kind !== 'unique' || wj.exactNumerals.size > 0 || wireJsonHasCaseCollision(raw))
      return `t:${JSON.stringify(raw)}`
    const v = canonValue(wj.value)
    return v === null ? null : `j:${v}`
  }
  const fold = f.requestBody ?? f.requestJson
  if (fold === undefined) return 'none'
  if (hasCaseCollidingKeys(fold)) return null
  const v = canonValue(fold)
  return v === null ? null : `j:${v}`
}

/** Lossy normalized path — ONLY widens guard/counter scope. */
function normLoosePath(path: string): string {
  const segs: string[] = []
  for (const seg of path.toLowerCase().split('/')) {
    if (seg === '' || seg === '.') continue
    if (seg === '..') segs.pop()
    else segs.push(seg)
  }
  return `/${segs.join('/')}`
}
const firstWinsPairs = (entries: readonly (readonly [string, string])[]): string =>
  [...new Map([...entries].reverse()).entries()].map(pairText).sort().join('&')
const lastWinsPairs = (entries: readonly (readonly [string, string])[]): string =>
  [...new Map(entries).entries()].map(pairText).sort().join('&')
/** Lossy normalized path — ONLY widens guard/counter scope: every decoded pair (repeats kept, order and `+`/`%20`
 * spelling dropped, as the WHATWG form reading does); an undecodable query stays raw. */
function looseTarget(pathAndQuery: string): string {
  const { path, rawQuery } = splitTarget(pathAndQuery),
    plane = parseDecodedFormUrlEncodedPlane(rawQuery),
    query =
      plane.kind === 'malformed_percent_encoding'
        ? rawQuery
        : plane.entries.map(pairText).sort().join('&')
  return `${normLoosePath(path)}?${query}`
}
/** Veto-polarity target set: full sorted pairs plus first-/last-wins projections across WHATWG and RFC 3986
 * (exact, case-folded, PHP-normalized, and structural bracket/dot, plus double-`?` and `;`-delimited) so repeated-key,
 * `+`, PHP, bracket, or case-colliding aliases never evade readback guards. */
function looseTargets(pathAndQuery: string): readonly string[] {
  const { path, rawQuery } = splitTarget(pathAndQuery),
    base = normLoosePath(path),
    out = new Set<string>([looseTarget(pathAndQuery)])
  const addEntries = (entries: readonly (readonly [string, string])[]): void => {
    out.add(`${base}?${entries.map(pairText).sort().join('&')}`)
    out.add(`${base}?${firstWinsPairs(entries)}`)
    out.add(`${base}?${lastWinsPairs(entries)}`)
  }
  for (const q of vetoQueryVariants(rawQuery)) {
    for (const plane of [
      parseDecodedFormUrlEncodedPlane(q),
      parseDecodedQueryPlane(`?${q}`),
      parseDecodedFormUrlEncodedPlane(q, { caseFoldKeys: true }),
      parseDecodedQueryPlane(`?${q}`, { caseFoldKeys: true }),
    ]) {
      if (plane.kind === 'malformed_percent_encoding') {
        out.add(`${base}?${q}`)
        continue
      }
      addEntries(plane.entries)
      addEntries(plane.entries.map(([k, v]) => [phpNormKey(k), v] as const))
      addEntries(structNormEntries(plane.entries))
    }
  }
  return [...out]
}

/** Witness identity: byte-exact target + request values; `null` = never a witness. */
export function exactKey(f: CapabilityFact): string | null {
  const { path, rawQuery } = splitTarget(f.pathAndQuery),
    body = exactBody(f)
  return body === null
    ? null
    : [norm(f.origin), f.operationKey, `${path}?${exactQuery(rawQuery)}`, body].join(SEP)
}
/** Case-colliding JSON object collapse (first- or last-wins, original or lowercased key) for veto-side arg shapes. */
function collapseCaseColliding(
  node: unknown,
  mode: 'first' | 'last',
  lower: boolean,
  depth = 0,
): unknown {
  if (depth > MAX_SHAPE_DEPTH || !node || typeof node !== 'object') return node
  if (Array.isArray(node)) return node.map(x => collapseCaseColliding(x, mode, lower, depth + 1))
  // Map + `Object.fromEntries` (CreateDataProperty): a `__proto__` key stays an own key, never the inherited setter.
  const out = new Map<string, unknown>()
  const seen = new Map<string, string>()
  for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
    const lk = k.toLowerCase()
    const prev = seen.get(lk)
    if (prev !== undefined) {
      if (mode === 'first') continue
      out.delete(prev)
    }
    const outKey = lower ? lk : k
    seen.set(lk, outKey)
    out.set(outKey, collapseCaseColliding(v, mode, lower, depth + 1))
  }
  return Object.fromEntries(out)
}
/** Wire-first veto/purity argument shapes: exact + wire-order case-folded first-/last-wins shapes. */
function argShapes(f: CapabilityFact): readonly string[] {
  const raw = f.requestBody
  const out = new Set<string>()
  if (typeof raw === 'string') {
    const roots = wireJsonCaseFoldedRoots(raw)
    if (roots.length === 0) out.add(argShape(undefined))
    else for (const r of roots) out.add(argShape(r))
  } else {
    const fold = f.requestBody ?? f.requestJson
    out.add(argShape(fold))
    if (fold !== undefined && fold !== null) {
      for (const mode of ['first', 'last'] as const)
        out.add(argShape(collapseCaseColliding(fold, mode, true)))
    }
  }
  return [...out]
}
/** Guard identity: loose target + argument shape. */
const targetKey = (f: CapabilityFact): string =>
  [norm(f.origin), f.operationKey, looseTarget(f.pathAndQuery), argShape(f.requestJson)].join(SEP)
/** Veto guard identities: loose targets × wire-first argument shapes (always includes `targetKey`). */
function targetKeys(f: CapabilityFact): readonly string[] {
  const head = `${norm(f.origin)}${SEP}${f.operationKey}${SEP}`,
    shapes = argShapes(f),
    out = new Set<string>([targetKey(f)])
  for (const t of looseTargets(f.pathAndQuery))
    for (const s of shapes) out.add(`${head}${t}${SEP}${s}`)
  return [...out]
}
/** Capability identity: operation + argument shape across ALL objects (object ACLs are not role evidence). */
export const opKey = (f: CapabilityFact): string =>
  [norm(f.origin), f.operationKey, argShape(f.requestJson)].join(SEP)
/** Veto/purity op keys: duplicate-key and case-colliding JSON wire bodies also tally first-/last-wins shapes. */
function opKeys(f: CapabilityFact): readonly string[] {
  const head = `${norm(f.origin)}${SEP}${f.operationKey}${SEP}`,
    out = new Set<string>([opKey(f)])
  for (const s of argShapes(f)) out.add(`${head}${s}`)
  return [...out]
}

export interface CellStats {
  s: number
  d: number
  u: number
}
type ActorStats = Map<string, CellStats>
interface TenantCells {
  readonly exact: Map<string, ActorStats>
  readonly op: Map<string, ActorStats>
  readonly exactOps: Map<string, readonly string[]>
}

export function bump(
  cells: Map<string, ActorStats>,
  key: string,
  actor: string,
  outcome: CapabilityOutcome,
): void {
  const byActor = cells.get(key) ?? new Map<string, CellStats>()
  cells.set(key, byActor)
  const st = byActor.get(actor) ?? { s: 0, d: 0, u: 0 }
  byActor.set(actor, st)
  if (outcome === 'success') st.s += 1
  else if (outcome === 'denied') st.d += 1
  else st.u += 1
}

function groupByTenant(facts: readonly CapabilityFact[]): Map<string, TenantCells> {
  const out = new Map<string, TenantCells>()
  for (const f of facts) {
    const tenant = norm(f.tenant),
      actor = norm(f.canonicalActor)
    if (!tenant || !actor) continue
    const outcome = classifyCapabilityOutcome(f)
    if (outcome === 'neutral') continue
    const cells = out.get(tenant) ?? { exact: new Map(), op: new Map(), exactOps: new Map() }
    out.set(tenant, cells)
    const ops = opKeys(f),
      exact = exactKey(f)
    for (const op of ops) bump(cells.op, op, actor, outcome)
    if (exact !== null) {
      bump(cells.exact, exact, actor, outcome)
      const prev = cells.exactOps.get(exact)
      cells.exactOps.set(exact, prev ? [...new Set([...prev, ...ops])] : ops)
    }
  }
  return out
}

export const pureDenied = (st: CellStats | undefined): boolean =>
  Boolean(st && st.d > 0 && st.s === 0 && st.u === 0)
export const pureSuccess = (st: CellStats | undefined): boolean =>
  Boolean(st && st.s > 0 && st.d === 0 && st.u === 0)

/**
 * Ambiguity-monotone veto polarity: the cell may read pure under SOME resolution of its `unstable` readings (no decisive
 * opposite reading). Turning a decisive reading `unstable` only ever GROWS these; on decisive cells they are the pure
 * readings.
 */
const mayBePureDenied = (st: CellStats | undefined): boolean =>
  Boolean(st && st.s === 0 && st.d + st.u > 0)
const mayBePureServed = (st: CellStats | undefined): boolean =>
  Boolean(st && st.d === 0 && st.s + st.u > 0)
const link = (g: Map<string, Set<string>>, p: string, q: string): void => {
  g.set(p, (g.get(p) ?? new Set()).add(q))
}

/**
 * The witness graphs of one lattice, split by polarity (R3-05 r305-qa-05ed-cap-lattice-rbac-v2) so ambiguity is
 * monotone: an `unstable` reading in place of a decisive one only shrinks `credit` and only grows `counter` and
 * `poisoned`, so it never flips a reject into a confirm.
 *   - `counter` (veto polarity): `p` may be served and `q` may be denied on one operation-wide cell.
 *   - `credit`: a stable witness cell (`p` only denied, `q` only served, operation-wide purity for both), never
 *     against a counter.
 *   - `poisoned`: principals on a cycle of the VETO graph: the credit graph under its most permissive resolution of
 *     `unstable` readings (a witness cell where `p` may read pure denied and `q` pure served, operation-wide too, cut
 *     only by a decisive counter: `p` served and `q` denied on one operation). An ambiguous closing edge therefore keeps
 *     a cycle closed, incomparable peers stay acyclic, and on decisive cells it is exactly the credit graph.
 *   - `mayDominance` (veto polarity, P0 f059c642b8): `p -> q` when `p` MAY sit below `q` under some resolution of the `unstable`
 *     readings: `q` reachable from `p` on the veto graph with no decisive counter. No cycle prunes it (a decisive credit
 *     cycle through a holder poisons it on the credit side only; facts that never touch the actor must not lift its
 *     refutation). It contains the credit dominance of every resolution and only grows with ambiguity.
 */
export interface LatticeWitnessGraphs {
  readonly counter: ReadonlySet<string>
  readonly credit: ReadonlyMap<string, ReadonlySet<string>>
  readonly poisoned: ReadonlySet<string>
  readonly mayDominance: ReadonlyMap<string, ReadonlySet<string>>
}
export function latticeWitnessGraphs(
  ops: Iterable<ReadonlyMap<string, CellStats>>,
  exact: ReadonlyMap<string, ReadonlyMap<string, CellStats>>,
  purityCells: (exactKey: string) => readonly ReadonlyMap<string, CellStats>[],
): LatticeWitnessGraphs {
  const counter = new Set<string>(),
    confirmed = new Set<string>()
  for (const byActor of ops)
    for (const [p, sp] of byActor)
      for (const [q, sq] of byActor) {
        if (p === q) continue
        if (sp.s + sp.u > 0 && sq.d + sq.u > 0) counter.add(edgeKey(p, q))
        if (sp.s > 0 && sq.d > 0) confirmed.add(edgeKey(p, q))
      }
  const credit = new Map<string, Set<string>>(),
    veto = new Map<string, Set<string>>()
  for (const [ek, byActor] of exact) {
    const pure = purityCells(ek)
    for (const [p, sp] of byActor) {
      const denied = pureDenied(sp) && pure.every(m => pureDenied(m.get(p))),
        mayDeny = mayBePureDenied(sp) && pure.every(m => mayBePureDenied(m.get(p)))
      for (const [q, sq] of byActor) {
        if (p === q) continue
        const key = edgeKey(p, q)
        if (mayDeny && mayBePureServed(sq) && pure.every(m => mayBePureServed(m.get(q))))
          if (!confirmed.has(key)) link(veto, p, q)
        if (
          denied &&
          pureSuccess(sq) &&
          pure.every(m => pureSuccess(m.get(q))) &&
          !counter.has(key)
        )
          link(credit, p, q)
      }
    }
  }
  const poisoned = new Set([...veto.keys()].filter(p => reachable(veto, p).has(p)))
  // Veto polarity never prunes a cycle (credit or veto): poisoning is a credit-side cut only.
  const mayDominance = new Map<string, Set<string>>()
  for (const p of veto.keys())
    for (const q of reachable(veto, p))
      if (p !== q && !confirmed.has(edgeKey(p, q))) link(mayDominance, p, q)
  return { counter, credit, poisoned, mayDominance }
}

function buildTenantLattice(cells: TenantCells): TenantCapabilityLattice {
  const principals = [...new Set([...cells.op.values()].flatMap(m => [...m.keys()]))].sort()
  if (principals.length > MAX_LATTICE_PRINCIPALS) {
    const reason = 'lattice_principals_oversized'
    const dominance = new Set<string>()
    return { kind: 'unobserved', reason, principals: Object.freeze(principals), dominance }
  }
  // Counter cells are operation-wide (any object); witness cells are byte-identical requests.
  const { counter, credit, poisoned, mayDominance } = latticeWitnessGraphs(
    cells.op.values(),
    cells.exact,
    ek => cells.exactOps.get(ek)!.map(k => cells.op.get(k)!),
  )
  // Veto-cycle principals are poisoned; inferred edges contradicted by a counter cell are dropped.
  const dominance = new Set<string>()
  for (const p of principals) {
    if (poisoned.has(p)) continue
    for (const q of reachable(credit, p))
      if (p !== q && !poisoned.has(q) && !counter.has(edgeKey(p, q))) dominance.add(edgeKey(p, q))
  }
  // Veto polarity reads `q` MAY sit below `p` as a refutation of `p ≺ q`: poisoning a principal on an ambiguous veto
  // cycle shrinks `dominance` and must never delete a reverse-dominance refutation (P0 f059c642b8).
  const vetoCounter = new Set(counter)
  for (const [q, above] of mayDominance) for (const p of above) vetoCounter.add(edgeKey(p, q))
  return {
    kind: 'observed',
    principals: Object.freeze(principals),
    dominance,
    counter: vetoCounter,
  }
}

/** Shared closure primitive: every node reachable from `from` over >= 1 edge (`from` itself only through a cycle). */
export function reachable<T>(edges: ReadonlyMap<T, ReadonlySet<T>>, from: T): Set<T> {
  const seen = new Set<T>(),
    queue = [...(edges.get(from) ?? [])]
  for (let n = queue.shift(); n !== undefined; n = queue.shift()) {
    if (seen.has(n)) continue
    seen.add(n)
    queue.push(...(edges.get(n) ?? []))
  }
  return seen
}

/** Per-tenant lattice; input past a physical ceiling is typed `unobserved` (never an empty observed lattice). */
export function buildCapabilityLattice(facts: readonly CapabilityFact[]): CapabilityLattice {
  if (facts.length > MAX_LATTICE_FACTS)
    return {
      kind: 'unobserved',
      reason: 'lattice_facts_oversized',
      tenants: new Map<never, never>(),
    }
  const tenants = new Map<string, TenantCapabilityLattice>()
  for (const [tenant, cells] of groupByTenant(facts)) tenants.set(tenant, buildTenantLattice(cells))
  return { kind: 'observed', tenants }
}

/**
 * The overflow that left `tenant`'s ordering unobserved, or `null` when it was observed (an absent tenant has no
 * capability cells: observed, with no edges). Every lattice reader hard-rejects a non-null result.
 */
export function unobservedCapabilityLattice(
  lattice: CapabilityLattice,
  tenant: string,
): CapabilityLatticeOverflow | null {
  if (lattice.kind === 'unobserved') return lattice.reason
  const t = lattice.tenants.get(norm(tenant))
  return t?.kind === 'unobserved' ? t.reason : null
}

/** True iff `inferior ≺ superior` inside `tenant` (never cross-tenant). */
export function assessCapabilityDominance(
  lattice: CapabilityLattice,
  tenant: string,
  inferior: string,
  superior: string,
): boolean {
  const p = norm(inferior),
    q = norm(superior),
    t = lattice.tenants.get(norm(tenant))
  return Boolean(t && p && q && p !== q && t.dominance.has(edgeKey(p, q)))
}

/**
 * C68-W1-K1: true iff an observed counter cell contradicts `inferior ≺ superior` inside `tenant` (inferior succeeded on
 * an operation superior was denied): positive evidence the order does not hold, unlike a silent or unobserved lattice.
 */
export function assessCapabilityCounter(
  lattice: CapabilityLattice,
  tenant: string,
  inferior: string,
  superior: string,
): boolean {
  const p = norm(inferior),
    q = norm(superior),
    t = lattice.tenants.get(norm(tenant))
  return t?.kind === 'observed' && p !== q && t.counter.has(edgeKey(p, q))
}

const uniqueById = <F extends CapabilityFact>(facts: readonly F[], id: string): F | null => {
  const hits = facts.filter(f => f.exchangeId === id)
  return hits.length === 1 ? hits[0]! : null
}

/** Request leaves into `out`; a raw body the builder left undecoded goes through the shared wire codec. */
function requestLeaves(f: CapabilityFact, out: Set<string>): LeafWalk {
  if (f.requestJson !== undefined && f.requestJson !== null)
    return collectLeaves(f.requestJson, out)
  if (typeof f.requestBody !== 'string' || !f.requestBody.trim()) return 'complete'
  const w = extractWireLeafSet({ body: f.requestBody })
  for (const l of w.leaves) out.add(norm(l.value))
  return w.truncated || w.bodyFormat === 'opaque' ? 'budget_exhausted' : 'complete'
}

/**
 * `yes` iff `subject` is a whole path segment, query value, or request leaf (case-folded); `unknown` when absent from
 * a request body the leaf walk could not fully see or decode (never proven absent).
 */
function referencesSubject(f: CapabilityFact, subject: string): 'yes' | 'no' | 'unknown' {
  if (!subject) return 'no'
  const tokens = new Set<string>(),
    { path } = splitTarget(f.pathAndQuery)
  for (const seg of path.split('/')) tokens.add(norm(seg))
  const raw = f.pathAndQuery.split('#')[0] ?? '',
    qi = raw.indexOf('?')
  if (qi >= 0) for (const [, v] of new URLSearchParams(raw.slice(qi + 1))) tokens.add(norm(v))
  const walk = requestLeaves(f, tokens)
  if (tokens.has(subject) || tokens.has(norm(encodeURIComponent(subject)))) return 'yes'
  return walk === 'complete' && !mentionsSubject(f, subject) ? 'no' : 'unknown'
}

const isWordChar = (c: string | undefined): boolean =>
  c !== undefined && ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c === '_')
/** Lenient `%XX` run decode (invalid UTF-8 becomes U+FFFD, never throws). */
const pctDecode = (s: string): string =>
  s.replace(/(?:%[0-9a-f]{2})+/gi, m =>
    new TextDecoder().decode(Uint8Array.from(m.slice(1).split('%'), h => parseInt(h, 16))),
  )
/** Lenient JSON `\uXXXX` / `\"` and XML numeric char-ref decode (out-of-range refs stay raw). */
const unescapeText = (s: string): string =>
  s.replace(
    /\\u([0-9a-f]{4})|\\(["\\/])|&#x([0-9a-f]{1,6});|&#([0-9]{1,7});/gi,
    (m, u?: string, c?: string, hx?: string, dec?: string) => {
      if (c) return c
      const cp = u ? parseInt(u, 16) : hx ? parseInt(hx, 16) : parseInt(dec ?? '', 10)
      return cp >= 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : m
    },
  )
/**
 * Delimited, case-folded mention of `subject` anywhere in the request body text (keys, structured part bodies, list
 * values; raw, percent-decoded, or JSON/XML-unescaped): a body mentioning it without an exact leaf match is never
 * proven absent.
 */
function mentionsSubject(f: CapabilityFact, subject: string): boolean {
  let text = typeof f.requestBody === 'string' ? f.requestBody : ''
  if (f.requestJson !== undefined && f.requestJson !== null) {
    try {
      text +=
        SEP + (typeof f.requestJson === 'string' ? f.requestJson : JSON.stringify(f.requestJson))
    } catch {
      return true
    }
  }
  const pct = pctDecode(text.replaceAll('+', ' '))
  text = [text, pct, unescapeText(text), unescapeText(pct)].join(SEP).toLowerCase()
  for (const needle of new Set([subject, norm(encodeURIComponent(subject))]))
    for (let i = text.indexOf(needle); i >= 0; i = text.indexOf(needle, i + 1))
      if (!isWordChar(text[i - 1]) && !isWordChar(text[i + needle.length])) return true
  return false
}

/** Non-read exchange that may have changed state (anything but a clean typed client rejection). */
const mayHaveMutated = (f: CapabilityFact): boolean =>
  !f.isReadOperation && !outcomeIsClientRejection(foldStatus(f.status))

/**
 * Owner-demotion guard: confirms only when a strictly inferior actor (pre-mutation lattice, same tenant, post-epoch
 * evidence) made a successful mutation NAMING the target subject, after which the target lost a byte-identical
 * operation (before = success, after = 401/403) with no intervening state change. Self-targeting is rejected.
 */
export function evaluateSuperiorTargetMutation(
  input: SuperiorTargetMutationInput,
): FactPredicateOutcome {
  const a = norm(input.actor),
    t = norm(input.target)
  if (!a || !t) return fail('missing_principal', 'principal_binding')
  if (a === t) return fail('self_target_mutation', 'principal_binding')
  const as = norm(input.actorSubjectId) || a,
    ts = norm(input.targetSubjectId) || t
  if (as === ts) return fail('self_target_mutation', 'principal_binding')
  if (input.facts.length > MAX_LATTICE_FACTS)
    return fail('lattice_input_oversized', 'capability_lattice')
  const m = uniqueById(input.facts, input.mutationExchangeId)
  const b = uniqueById(input.facts, input.beforeExchangeId),
    r = uniqueById(input.facts, input.afterExchangeId)
  if (!m || !b || !r) return fail('exchange_not_found', 'exchange_binding')
  const v = sealFactCustodyView(input.facts)
  if (v === null) return fail('readback_order', 'readback_binding')
  const tenant = norm(m.tenant)
  if (
    !tenant ||
    norm(m.canonicalActor) !== a ||
    m.isReadOperation ||
    !isHttp2xx(m.status) ||
    m.semanticOutcome !== 'ok' ||
    m.hasTypedDenialError ||
    m.replayVerified === false
  )
    return fail('mutation_not_effective', 'mutation')
  if (
    norm(b.canonicalActor) !== t ||
    norm(r.canonicalActor) !== t ||
    norm(b.tenant) !== tenant ||
    norm(r.tenant) !== tenant
  ) {
    return fail('readback_principal_mismatch', 'readback_binding')
  }
  const cell = targetKey(b),
    bCells = new Set(targetKeys(b)),
    aliasesB = (f: CapabilityFact): boolean => targetKeys(f).some(k => bCells.has(k)),
    exact = exactKey(b)
  if (exact === null || exactKey(r) !== exact || targetKey(m) === cell || aliasesB(m))
    return fail('readback_not_onf_identical', 'readback_binding')
  const mPath = looseTarget(m.pathAndQuery).split('?')[0]!,
    bPath = looseTarget(b.pathAndQuery).split('?')[0]!
  if (bPath === mPath || bPath.startsWith(`${mPath}/`))
    return fail('readback_resource_mutated', 'readback_binding')
  if (!v.before(b, m) || !v.before(m, r)) return fail('readback_order', 'readback_binding')
  if (classifyCapabilityOutcome(b) !== 'success' || classifyCapabilityOutcome(r) !== 'denied') {
    return fail('capability_not_revoked', 'capability_readback')
  }
  const sameCell = input.facts.filter(f => norm(f.tenant) === tenant && aliasesB(f))
  // Veto polarity: a fact not surely after (before) the mutation may precede (follow) it.
  const mayPrecedeM = (f: SealedCapabilityFact): boolean => !v.before(m, f),
    mayFollowM = (f: SealedCapabilityFact): boolean => !v.before(f, m)
  for (const f of sameCell) {
    const who = norm(f.canonicalActor),
      o = classifyCapabilityOutcome(f)
    if (who === t && o === 'unstable') return fail('readback_unstable', 'capability_readback')
    if (who === t && f !== m && mayPrecedeM(f) && o === 'denied')
      return fail('target_access_unstable_before', 'capability_readback')
    if (who === t && f !== m && mayFollowM(f) && o === 'success')
      return fail('target_access_restored', 'capability_readback')
    if (
      who !== t &&
      who &&
      // Veto polarity: an `unstable` fact may be a denial.
      (o === 'denied' || o === 'unstable') &&
      f !== m &&
      mayFollowM(f) &&
      sameCell.some(
        g =>
          g !== m &&
          norm(g.canonicalActor) === who &&
          mayPrecedeM(g) &&
          // Veto polarity: an `unstable` prior fact may be a success.
          mayBeServed(classifyCapabilityOutcome(g)),
      )
    )
      return fail('revocation_not_target_specific', 'capability_readback')
  }
  if (referencesSubject(m, ts) !== 'yes') return fail('mutation_not_target_bound', 'mutation')
  // BH83: seq is completion-ordered; a state change straddling the b..r window counts as intervening.
  const inWin = (f: SealedCapabilityFact) => f !== b && f !== r && v.mayLieIn(f, b, r, [m])
  if (input.facts.some(f => f !== m && inWin(f) && mayHaveMutated(f)))
    return fail('intervening_mutation', 'capability_readback')
  // Epoch partition: every fact that can move the lattice or an epoch is surely before or surely after the mutation.
  const placedBefore = new Set<SealedCapabilityFact>()
  for (const f of input.facts) {
    if (f === m) continue
    if (v.before(f, m)) placedBefore.add(f)
    else if (!v.before(m, f) && (mayHaveMutated(f) || classifyCapabilityOutcome(f) !== 'neutral'))
      return fail('epoch_order_unplaced', 'capability_lattice')
  }
  // Stale epoch: drop evidence predating any state change naming either principal. A change the leaf walk could not
  // fully see fails closed: advancing would also drop counter cells, keeping would keep a stale witness.
  const named = input.facts.filter(f => placedBefore.has(f) && mayHaveMutated(f))
  const refs = named.map(f => [referencesSubject(f, as), referencesSubject(f, ts)])
  if (refs.some(x => !x.includes('yes') && x.includes('unknown')))
    return fail('leaf_walk_budget_exhausted', 'capability_lattice')
  // BH95: host order places evidence against each epoch change; one that straddles a change is unplaceable.
  const epochs = named.filter((_, i) => refs[i]!.includes('yes'))
  const prior = input.facts.filter(f => placedBefore.has(f) && !epochs.includes(f))
  if (prior.some(f => epochs.some(e => !v.before(e, f) && !v.before(f, e))))
    return fail('epoch_order_unplaced', 'capability_lattice')
  const lattice = buildCapabilityLattice(prior.filter(f => epochs.every(e => v.before(e, f))))
  if (unobservedCapabilityLattice(lattice, tenant) !== null)
    return fail('capability_lattice_unobserved', 'capability_lattice')
  if (!assessCapabilityDominance(lattice, tenant, a, t))
    return fail('actor_not_strictly_inferior', 'capability_lattice')
  return pass('inferior_actor_revoked_superior_capability')
}
