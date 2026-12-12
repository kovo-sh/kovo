/**
 * C13-S1 `query-differential` oracle (pure, sync, fail-closed) for `sqli_boolean` / `sqli_error` / `nosqli`:
 * baseline plus TWO true/false pairs show `true ≈ baseline`, `true ≠ false` on non-volatile structure. Volatility is
 * drift only: JSON leaves that differ between same-polarity repeats, and text-token slots where those repeats drifted
 * (order-preserving Unicode sequences, `core/text/unicode-tokens.ts`). Never value shape, length or field-name lists.
 */
import {
  foldOutcome,
  outcomeIsMalformedRefusal,
  outcomeIsOk,
  type OutcomeExchange,
  type TypedOutcome,
} from '../support/typed-outcome.ts'
import { booleanCarrierRejection } from '../support/boolean-pair.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import {
  bindEvidence,
  operationBindingSuffix,
  operationRequirement,
} from '../support/evidence-binding.ts'
import { MAX_WIRE_LEAVES, walkJsonLeaves, type WireLeaf } from '../wire-leaves.ts'
import {
  deriveRepeatDrift,
  unexplainedDrift,
  unicodeTokens,
  type DriftRead,
} from '../../core/text/unicode-tokens.ts'

export type QueryDiffVulnClass = 'sqli_boolean' | 'sqli_error' | 'nosqli'

export interface QueryDiffExchange extends OutcomeExchange {
  readonly exchangeId: string
  /** Host transcript send order; the four arms must be nested (ABBA) so per-polarity noise drifts. */
  readonly seq: number
  readonly method: string
  readonly pathAndQuery: string
}

export interface QueryDiffPair {
  readonly trueStep: QueryDiffExchange
  readonly falseStep: QueryDiffExchange
}

export interface QueryDiffInput {
  readonly vulnClass: QueryDiffVulnClass
  readonly baseline: QueryDiffExchange
  readonly pair1: QueryDiffPair
  readonly pair2: QueryDiffPair
}

/** Reason code (machine contract) -> fixed human-facing reason. */
const REASONS = {
  confirmed: 'baseline ≈ true ≠ false on non-volatile structure across two independent pairs',
  malformed_input:
    'vulnClass, baseline, two pairs and exchange id/method/pathAndQuery are required',
  input_over_cap: 'response exceeds node/depth/byte cap or the token alignment ceiling',
  duplicate_exchange: 'baseline and all four arms must be distinct exchanges',
  route_mismatch: 'all arms must share method and path',
  operation_unbound: 'an arm decodes to a different operation than the baseline',
  operation_unobserved:
    'an arm or baseline operation is not decoded (codec sentinel / repeated key)',
  arms_not_nested:
    'true/false arms must carry host send order nested ABBA (t1<f1<f2<t2 or f1<t1<t2<f2)',
  same_request_arms: 'true and false arms sent identical requests',
  same_request_repeats:
    'an operand separating the true and false arms recurs across arms (each round needs freshly minted operands)',
  operand_token_asymmetry:
    'true and false arms differ in word-token, character or operator-pattern multisets (a search or input filter splits them)',
  true_arm_replays_baseline: 'true arm replays the baseline request (no injected predicate)',
  intentional_query_dsl_slot: 'baseline carrier is absent, ambiguous, or a query-DSL expression',
  baseline_error: 'baseline outcome is error / non-2xx / error envelope',
  identical_error_envelopes: 'both arms return the same error envelope',
  true_not_baseline_equivalent: 'true arm is not structurally equivalent to the baseline',
  identical_true_false: 'true and false arms returned identical responses',
  volatile_only_divergence: 'true/false arms differ only in volatile fields',
  non_repeatable_pair: 'only one of two independent pairs diverges',
  false_arm_unstable: 'false arms disagree structurally across pairs',
  false_arm_error: 'boolean-class false arm fails without an observable predicate result',
  error_only_evidence: 'error differential lacks independent semantic evidence',
  false_arm_not_error: 'error-class false arm does not surface an error outcome',
} as const

export type QueryDiffReasonCode = keyof typeof REASONS

export interface QueryDiffVerdict {
  readonly confirmed: boolean
  readonly oracleId: 'query_differential'
  readonly vulnClass: QueryDiffVulnClass | null
  readonly reasonCode: QueryDiffReasonCode
  readonly rejectedBy: QueryDiffReasonCode | null
  readonly reason: string
  /** Offending exchange on reject; pair-2 false step on confirm. */
  readonly witnessExchangeId: string | null
}

/** Response fingerprint. `leaves`: JSON concrete path -> typed scalar; `text`: token sequence of a non-JSON body. */
interface Fingerprint {
  readonly kind: string
  readonly status: number | null
  readonly shape: string
  readonly counts: string
  readonly leaves: ReadonlyMap<string, string>
  readonly text: readonly string[]
}

const VULN_CLASSES: ReadonlySet<string> = new Set(['sqli_boolean', 'sqli_error', 'nosqli'])
const MAX_BODY_CHARS = 4 * 1024 * 1024
const MAX_NODES = 20_000
const MAX_DEPTH = 32

const nonEmpty = (v: unknown): v is string => typeof v === 'string' && v.trim().length > 0
const isDigit = (ch: string | undefined): boolean => ch !== undefined && ch >= '0' && ch <= '9'

function verdict(
  reasonCode: QueryDiffReasonCode,
  witnessExchangeId: string | null,
  vulnClass: QueryDiffVulnClass | null = null,
): QueryDiffVerdict {
  const confirmed = reasonCode === 'confirmed'
  const rejectedBy = confirmed ? null : reasonCode
  const reason: string = REASONS[reasonCode]
  const oracleId = 'query_differential' as const
  return Object.freeze({
    confirmed,
    oracleId,
    vulnClass,
    reasonCode,
    rejectedBy,
    reason,
    witnessExchangeId,
  })
}

function parseBody(ex: QueryDiffExchange): unknown {
  if (ex.responseJson !== undefined) return ex.responseJson
  const body = typeof ex.responseBody === 'string' ? ex.responseBody.trim() : ''
  if (!body.startsWith('{') && !body.startsWith('[')) return undefined
  try {
    return JSON.parse(body) as unknown
  } catch {
    return undefined
  }
}

const scalarTag = (v: unknown): string => (v === null ? 'null' : typeof v)

/** Build the fingerprint; `null` when the body blows the node / depth / byte caps. */
function fingerprint(ex: QueryDiffExchange, outcome: TypedOutcome): Fingerprint | null {
  const shape: string[] = []
  const counts: string[] = []
  const leaves = new Map<string, string>()
  let text: string[] = []
  const json = parseBody(ex)
  if (json === undefined) {
    const body = typeof ex.responseBody === 'string' ? ex.responseBody : ''
    if (body.length > MAX_BODY_CHARS) return null
    text = unicodeTokens(body)
  } else {
    let nodes = 0
    const walk = (v: unknown, path: string, shapePath: string, depth: number): boolean => {
      if (++nodes > MAX_NODES || depth > MAX_DEPTH) return false
      if (Array.isArray(v)) {
        shape.push(`${shapePath}:array`)
        counts.push(`${path}=${v.length}`)
        return v.every((x, i) => walk(x, `${path}[${i}]`, `${shapePath}[]`, depth + 1))
      }
      if (v !== null && typeof v === 'object') {
        shape.push(`${shapePath}:object`)
        const keys = Object.keys(v).sort()
        return keys.every(k =>
          walk((v as Record<string, unknown>)[k], `${path}.${k}`, `${shapePath}.${k}`, depth + 1),
        )
      }
      shape.push(`${shapePath}:${scalarTag(v)}`)
      leaves.set(path, `${scalarTag(v)}:${String(v)}`)
      return true
    }
    if (!walk(json, '$', '$', 0)) return null
  }
  return {
    kind: outcome.kind,
    status: outcome.status,
    shape: [...new Set(shape)].sort().join('\n'),
    counts: counts.sort().join('\n'),
    leaves,
    text,
  }
}

/** Leaf paths differing (or one-sided) between two same-polarity repeats. */
function noiseFloor(a: Fingerprint, b: Fingerprint, into: Set<string>): void {
  for (const [k, v] of a.leaves) if (b.leaves.get(k) !== v) into.add(k)
  for (const k of b.leaves.keys()) if (!a.leaves.has(k)) into.add(k)
}

/** Noise: JSON leaf paths plus each arm's text drift slots (a lone read, e.g. the baseline, has none). */
interface Noise {
  readonly paths: ReadonlySet<string>
  readonly text: (exchangeId: string) => DriftRead
}

/**
 * `equal` modulo noise; `differs` on a structural / JSON-leaf difference or a text hunk that touches no drift slot;
 * `ambiguous` when every remaining text hunk touches a slot (neither equal nor evidence); `over_cap` past the token
 * alignment ceiling (fail closed by the caller).
 */
type Equivalence = 'equal' | 'ambiguous' | 'differs' | 'over_cap'

function equivalent(
  a: Fingerprint & { readonly id: string },
  b: Fingerprint & { readonly id: string },
  noise: Noise,
): Equivalence {
  if (a.kind !== b.kind || a.status !== b.status || a.shape !== b.shape || a.counts !== b.counts)
    return 'differs'
  for (const [k, v] of a.leaves) if (!noise.paths.has(k) && b.leaves.get(k) !== v) return 'differs'
  for (const k of b.leaves.keys()) if (!noise.paths.has(k) && !a.leaves.has(k)) return 'differs'
  const delta = unexplainedDrift(noise.text(a.id), noise.text(b.id))
  if (delta.kind === 'over_ceiling') return 'over_cap'
  if (delta.unexplained.length === 0) return 'equal'
  return delta.evidence.length > 0 ? 'differs' : 'ambiguous'
}

/**
 * Nested (ABBA) send order: the inner same-polarity pair sits between the outer one, so a monotone value constant per
 * polarity is constant overall, and alternating noise drifts inside the back-to-back inner pair.
 */
function nestedArms(p1: QueryDiffPair, p2: QueryDiffPair): boolean {
  const [t1, f1, t2, f2] = [p1.trueStep, p1.falseStep, p2.trueStep, p2.falseStep].map(e => e.seq)
  if (![t1, f1, t2, f2].every(n => Number.isSafeInteger(n))) return false
  return (t1! < f1! && f1! < f2! && f2! < t2!) || (f1! < t1! && t1! < t2! && t2! < f2!)
}

/** Serialized view; unserializable -> per-arm unique sentinel. */
function safeJson(v: unknown, id: string): string {
  try {
    return JSON.stringify(v ?? null) ?? 'null'
  } catch {
    return `\u0000unserializable:${id}`
  }
}

const rawBody = (ex: QueryDiffExchange): string =>
  typeof ex.responseBody === 'string' ? ex.responseBody : safeJson(ex.responseJson, ex.exchangeId)

const headerMap = (ex: Pick<QueryDiffExchange, 'requestHeaders'>): Map<string, string> => {
  const h = ex.requestHeaders && typeof ex.requestHeaders === 'object' ? ex.requestHeaders : {}
  return new Map(
    Object.entries(h).map(([k, v]) => [k.trim().toLowerCase(), String(v ?? '').trim()]),
  )
}

/** Predicate headers: one value per polarity, distinct from each other and the baseline (no nonces / sessions). */
function carrierHeaders(all: readonly QueryDiffExchange[]): string[] {
  const hm = all.map(headerMap)
  return [...new Set(hm.flatMap(m => [...m.keys()]))].sort().filter(k => {
    const [b, t1, f1, t2, f2] = hm.map(m => m.get(k) ?? null)
    return t1 === t2 && f1 === f2 && new Set([b, t1, f1]).size === 3
  })
}

const requestKey = (ex: QueryDiffExchange, hdrs: readonly string[]): string => {
  const h = hdrs.map(k => headerMap(ex).get(k) ?? null)
  const m = ex.method.trim().toUpperCase()
  return `${m} ${ex.pathAndQuery}\n${ex.requestBody ?? ''}\n${safeJson([ex.requestJson, h], ex.exchangeId)}`
}

/** Host-recorded request plane of an arm (an absent origin is the empty origin on every arm alike). */
const recorded = (ex: QueryDiffExchange) => ({
  origin: ex.origin ?? '',
  method: ex.method,
  pathAndQuery: ex.pathAndQuery,
  requestHeaders: ex.requestHeaders,
  requestBody: ex.requestBody ?? ex.requestJson,
})

const routeKey = (ex: QueryDiffExchange): string => {
  const q = ex.pathAndQuery.indexOf('?')
  return `${ex.method.trim().toUpperCase()} ${q >= 0 ? ex.pathAndQuery.slice(0, q) : ex.pathAndQuery}`
}

/** Drop `[n]` / `[]` segments: array items and repeated keys form one carrier group. */
const groupOf = (p: string): string =>
  p
    .split('[')
    .map((s, i) => {
      const k = s.indexOf(']')
      return i && k >= 0 && [...s.slice(0, k)].every(isDigit) ? s.slice(k + 1) : (i ? '[' : '') + s
    })
    .join('')

const pushTo = (m: Map<string, string[]>, k: string, v: string): void => {
  const vs = m.get(k)
  if (vs) vs.push(v)
  else m.set(k, [v])
}

/** Request plane of one read (the fresh-operand precondition never looks at a response). */
type OperandRequest = Pick<
  QueryDiffExchange,
  'method' | 'pathAndQuery' | 'requestHeaders' | 'requestJson' | 'requestBody'
>

const protocolRequest = (e: OperandRequest) => ({
  method: e.method,
  path: e.pathAndQuery,
  headers: e.requestHeaders ?? undefined,
  body: e.requestJson ?? e.requestBody ?? undefined,
})

/** Decoded arg leaves + raw repeated query keys (the decoder keeps the last); null over cap. */
function wireArgLeaves(e: OperandRequest): readonly WireLeaf[] | null {
  const req = protocolRequest(e)
  const { path } = req
  const q = path.indexOf('?')
  const raw = new Map<string, string[]>()
  for (const [k, v] of new URLSearchParams(q >= 0 ? path.slice(q + 1) : ''))
    pushTo(raw, groupOf(k), v)
  const dup = Object.fromEntries([...raw].filter(([, vs]) => vs.length > 1))
  const w = walkJsonLeaves({ args: decodeProtocolRequest(req).args, dup }, { onOverflow: 'fail' })
  return w.ok ? w.leaves : null
}

/** Group -> sibling values (array items / repeated keys) in an unambiguous encoding (never a space-join). */
const encodeGroups = (leaves: readonly { group: string; value: string }[]): Map<string, string> => {
  const out = new Map<string, string[]>()
  for (const l of leaves) pushTo(out, l.group, l.value)
  return new Map([...out].map(([g, vs]) => [g, JSON.stringify(vs)]))
}

/** Wire-level arg groups (fresh-operand precondition); null over cap. */
function argGroups(e: OperandRequest): Map<string, string> | null {
  const leaves = wireArgLeaves(e)
  return leaves && encodeGroups(leaves.map(l => ({ group: groupOf(l.path), value: l.value })))
}

/** Concrete scalar leaf; `carrier` is the wire arg group whose (possibly JSON-in-string) value it came from. */
interface ConcreteLeaf {
  readonly group: string
  readonly carrier: string
  readonly value: string
}

/**
 * Concrete leaves: every query / form / body string holding a JSON object or array is unwrapped recursively (bounded
 * by the wire leaf and depth caps), so the DSL guard sees the literals a server evaluates, not the JSON text around
 * them. A value that does not parse stays one opaque leaf at its own path. null over cap (fail closed).
 */
function concreteArgLeaves(e: OperandRequest): ConcreteLeaf[] | null {
  const wire = wireArgLeaves(e)
  if (!wire) return null
  const out: ConcreteLeaf[] = []
  const unwrap = (value: string, group: string, carrier: string, depth: number): boolean => {
    if (out.length >= MAX_WIRE_LEAVES || depth > MAX_DEPTH) return false
    const t = value.trim()
    let parsed: unknown
    if (t.startsWith('{') || t.startsWith('[')) {
      try {
        parsed = JSON.parse(t) as unknown
      } catch {
        parsed = undefined // not JSON: an opaque scalar leaf
      }
    }
    if (parsed === null || typeof parsed !== 'object') {
      out.push({ group, carrier, value })
      return true
    }
    const w = walkJsonLeaves(parsed, { onOverflow: 'fail', prefix: `${group}\u0000` })
    return w.ok && w.leaves.every(l => unwrap(l.value, groupOf(l.path), carrier, depth + 1))
  }
  for (const l of wire) if (!unwrap(l.value, groupOf(l.path), groupOf(l.path), 0)) return null
  return out
}

/**
 * A rewritten group needs an unambiguous baseline carrier. Validate its concrete value in isolation.
 * Multiple leaves are ambiguous unless every value consists solely of decimal digits, which cannot span a clause.
 */
function dslCarrierRewritten(
  base: readonly ConcreteLeaf[],
  trues: readonly (readonly ConcreteLeaf[])[],
): boolean {
  const [bl, ...ts] = [base, ...trues].map(encodeGroups)
  const groups = new Set([...bl!.keys(), ...ts.flatMap(t => [...t.keys()])])
  const valuesByCarrier = new Map<string, string[]>()
  for (const { carrier, value } of base) pushTo(valuesByCarrier, carrier, value)
  return [...groups].some(g => {
    if (ts.every(t => t.get(g) === bl!.get(g))) return false
    const leaf = base.find(l => l.group === g)
    const values = leaf && valuesByCarrier.get(leaf.carrier)
    if (!values) return true
    if (values.length > 1 && !values.every(v => v.length > 0 && [...v].every(isDigit))) return true
    return values.some(v => booleanCarrierRejection(v) !== null)
  })
}

/**
 * Fresh operands. Drift sees only noise that differs between same-polarity repeats; a response frozen per distinct
 * request (cache keyed on the operand, per-request frozen clock) replays identical bytes for an identical repeat, so no
 * slot forms and a value frozen at each arm's first send reads as a stable true-vs-false delta. Every arg group that
 * separates the true and false arms of a round must therefore carry pairwise-distinct values across `t1 f1 t2 f2`, and
 * at least one such group must exist. Carrier headers are one value per polarity by definition (they repeat), so any
 * carrier header fails too. Arms: `[t1, f1, t2, f2]`.
 */
function operandsRepeat(
  arms: readonly ReadonlyMap<string, string>[],
  carrierHeaderCount: number,
): boolean {
  if (carrierHeaderCount > 0) return true
  const [t1, f1, t2, f2] = arms
  const separating = [...new Set(arms.flatMap(a => [...a.keys()]))].filter(
    g => t1!.get(g) !== f1!.get(g) || t2!.get(g) !== f2!.get(g),
  )
  if (separating.length === 0) return true
  return separating.some(g => new Set(arms.map(a => a.get(g) ?? null)).size !== arms.length)
}

const WORD_CHAR_RE = /^[\p{L}\p{N}]$/u
const charClass = (c: string | undefined): string =>
  c === undefined ? '^' : WORD_CHAR_RE.test(c) ? (/^\p{N}$/u.test(c) ? '0' : 'a') : c

/**
 * Symmetry sample of one concrete value: its word tokens, its characters and its operator pattern (every non-word
 * character with its class-abstracted neighbours, so `digit=digit` and `digit>=digit` stay apart).
 */
function pushSymmetry(into: string[][], value: string): void {
  const [tokens, chars, pattern] = into as [string[], string[], string[]]
  tokens.push(...unicodeTokens(value))
  const cs = [...value]
  chars.push(...cs)
  cs.forEach((c, i) => {
    if (!WORD_CHAR_RE.test(c)) pattern.push(`${charClass(cs[i - 1])}${c}${charClass(cs[i + 1])}`)
  })
}

/**
 * Group -> sorted word-token, character and operator-pattern multisets of its concrete values. A body the REST
 * decoder does not turn into arg leaves (opaque text / XML, or a non-REST envelope such as a GraphQL document with
 * inline literals) is one more group: its whole text. null over cap.
 */
function tokenPlane(
  e: OperandRequest,
  leaves: readonly ConcreteLeaf[],
): Map<string, string> | null {
  const byGroup = new Map<string, string[][]>()
  const sample = (g: string): string[][] => {
    const got = byGroup.get(g)
    if (got) return got
    const fresh: string[][] = [[], [], []]
    byGroup.set(g, fresh)
    return fresh
  }
  for (const l of leaves) pushSymmetry(sample(l.group), l.value)
  const { body } = protocolRequest(e)
  const text = typeof body === 'string' ? body : body === undefined ? '' : safeJson(body, '')
  if (text) {
    const withBody = wireArgLeaves(e)
    const bare = wireArgLeaves({ ...e, requestBody: null, requestJson: undefined })
    if (!withBody || !bare) return null
    const rest = decodeProtocolRequest(protocolRequest(e)).transport === 'rest'
    if (!rest || withBody.length === bare.length) {
      byGroup.delete('\u0000body')
      pushSymmetry(sample('\u0000body'), text)
    }
  }
  return new Map([...byGroup].map(([g, ms]) => [g, JSON.stringify(ms.map(m => [...m].sort()))]))
}

/**
 * Run 3 CWE-89 FP: a token / trigram / full-text search ranks `x a a` above `x a b` because the true arm carries fewer
 * distinct words, and a naive input filter refusing one comparison adjacency (`digit=digit`) refuses only the arm that
 * carries it, so `true ≈ baseline`, `true ≠ false` holds with no predicate evaluated. Every arg group (absent = empty)
 * must hold the same word-token, character and operator-pattern multisets on both arms; over cap counts as asymmetric
 * (fail closed).
 */
function operandTokenAsymmetric(
  t: OperandRequest,
  f: OperandRequest,
  ct: readonly ConcreteLeaf[],
  cf: readonly ConcreteLeaf[],
): boolean {
  const [tp, fp] = [tokenPlane(t, ct), tokenPlane(f, cf)]
  if (!tp || !fp) return true
  return [...new Set([...tp.keys(), ...fp.keys()])].some(
    g => (tp.get(g) ?? '[[],[],[]]') !== (fp.get(g) ?? '[[],[],[]]'),
  )
}

/** Request plane of one `structural_diff` read (host-recorded request + persona). */
export interface PairedRead {
  readonly method: string
  readonly pathAndQuery: string
  readonly headers: Readonly<Record<string, string>>
  readonly body: string | null
  readonly personaHandle?: string | null
}

/**
 * `same_request_repeats` for a paired N-round differential (`structural_diff`; R3-05 C51 review round 3): round `i`
 * pairs `controls[i]` with `variants[i]`. Every arg group, request header, persona, method + path or raw body that
 * separates a round's arms must carry pairwise-distinct values across ALL reads of both arms, else a response frozen
 * per request (cache keyed on the operand, per-request frozen clock) never drifts within an arm and reads as a stable
 * control-vs-variant delta. Byte-identical arm requests cannot key such a cache apart (no separating group is not a
 * repeat); a missing request or an over-cap decode counts as a repeat (fail closed).
 */
export function pairedOperandsRepeat(
  controls: readonly (PairedRead | null)[],
  variants: readonly (PairedRead | null)[],
): boolean {
  const maps: Map<string, string>[] = []
  for (const r of [...controls, ...variants]) {
    const req = r && { ...r, requestHeaders: r.headers, requestBody: r.body }
    const args = req && nonEmpty(req.method) && nonEmpty(req.pathAndQuery) ? argGroups(req) : null
    if (!req || !args) return true
    for (const [k, v] of headerMap(req)) args.set(`\u0000header:${k}`, v)
    args.set('\u0000persona', r.personaHandle ?? '')
    // Round 4: path segments, method and opaque bodies decode to no arg group but still key a per-request cache.
    const q = r.pathAndQuery.indexOf('?')
    const path = q < 0 ? r.pathAndQuery : r.pathAndQuery.slice(0, q)
    args.set('\u0000route', `${r.method.trim().toUpperCase()} ${path}`)
    args.set('\u0000body', r.body ?? '')
    maps.push(args)
  }
  const rounds = Math.min(controls.length, variants.length)
  const separating = [...new Set(maps.flatMap(m => [...m.keys()]))].filter(g =>
    maps.slice(0, rounds).some((c, i) => c.get(g) !== maps[controls.length + i]!.get(g)),
  )
  return separating.some(g => new Set(maps.map(m => m.get(g) ?? null)).size !== maps.length)
}

function wellFormed(ex: unknown): ex is QueryDiffExchange {
  if (!ex || typeof ex !== 'object') return false
  const e = ex as QueryDiffExchange
  return nonEmpty(e.exchangeId) && nonEmpty(e.method) && nonEmpty(e.pathAndQuery)
}

/** Evaluate the `query_differential` custody differential (first defect wins). */
export function evaluateQueryDifferentialOracle(input: QueryDiffInput): QueryDiffVerdict {
  if (!input || typeof input !== 'object') return verdict('malformed_input', null)
  const vc = VULN_CLASSES.has(input.vulnClass) ? input.vulnClass : null
  const { baseline: base, pair1: p1, pair2: p2 } = input
  if (!vc || !p1 || !p2) return verdict('malformed_input', null)
  const no = (code: QueryDiffReasonCode, ex: QueryDiffExchange): QueryDiffVerdict =>
    verdict(code, ex.exchangeId, vc)
  const all = [base, p1.trueStep, p1.falseStep, p2.trueStep, p2.falseStep]
  if (!all.every(wellFormed)) return verdict('malformed_input', null, vc)
  if (new Set(all.map(e => e.exchangeId)).size !== all.length)
    return no('duplicate_exchange', p2.trueStep)
  if (!nestedArms(p1, p2)) return no('arms_not_nested', p2.trueStep)
  const off = all.find(e => routeKey(e) !== routeKey(base))
  if (off) return no('route_mismatch', off)
  // C-BIND-2: every arm runs the baseline's decoded operation (single-endpoint GraphQL / JSON-RPC share one path).
  const arms = all.slice(1)
  const op = bindEvidence(arms.map(e => operationRequirement(recorded(base), recorded(e))))
  const opCode = operationBindingSuffix(op)
  if (opCode) return no(opCode, !op.bound && 'index' in op ? arms[op.index]! : base)
  const pairs = [p1, p2]
  const hdrs = carrierHeaders(all)
  const key = (e: QueryDiffExchange): string => requestKey(e, hdrs)
  const sameReq = pairs.find(p => key(p.trueStep) === key(p.falseStep))
  if (sameReq) return no('same_request_arms', sameReq.falseStep)
  const replay = pairs.find(p => key(p.trueStep) === key(base))
  if (replay) return no('true_arm_replays_baseline', replay.trueStep)
  const [bl, t1, f1, t2, f2] = all.map(argGroups)
  const [cb, ct1, cf1, ct2, cf2] = all.map(concreteArgLeaves)
  if (!bl || !t1 || !f1 || !t2 || !f2 || !cb || !ct1 || !cf1 || !ct2 || !cf2)
    return no('input_over_cap', base)
  if (dslCarrierRewritten(cb, [ct1, ct2])) return no('intentional_query_dsl_slot', base)
  // R3-05 C53 review: freshness must also hold on the concrete groups the DSL guard reads, else a true arm that only
  // re-serializes the baseline JSON carrier is wire-fresh yet rewrites no concrete group the guard ever checks.
  const concreteArms = [ct1, cf1, ct2, cf2].map(c => encodeGroups(c))
  const outcomes = new Map(all.map(e => [e.exchangeId, foldOutcome(e)] as const))
  const oc = (e: QueryDiffExchange): TypedOutcome => outcomes.get(e.exchangeId)!
  const fps = new Map<string, Fingerprint>()
  for (const e of all) {
    const f = fingerprint(e, oc(e))
    if (!f) return no('input_over_cap', e)
    fps.set(e.exchangeId, f)
  }
  const fp = (e: QueryDiffExchange): Fingerprint & { readonly id: string } => ({
    ...fps.get(e.exchangeId)!,
    id: e.exchangeId,
  })
  const ok = (e: QueryDiffExchange): boolean => outcomeIsOk(oc(e))
  // Noise comes only from same-polarity repeats (pair1 vs pair2); the baseline is a lone read with no slots.
  const paths = new Set<string>()
  noiseFloor(fp(p1.trueStep), fp(p2.trueStep), paths)
  noiseFloor(fp(p1.falseStep), fp(p2.falseStep), paths)
  const slots = new Map<string, DriftRead>([
    [base.exchangeId, { tokens: fp(base).text, slots: [] }],
  ])
  for (const [a, b] of [
    [p1.trueStep, p2.trueStep],
    [p2.trueStep, p1.trueStep],
    [p1.falseStep, p2.falseStep],
    [p2.falseStep, p1.falseStep],
  ] as const) {
    const drift = deriveRepeatDrift([fp(a).text, fp(b).text])
    if (drift.kind === 'over_ceiling') return no('input_over_cap', a)
    slots.set(a.exchangeId, drift.reference)
  }
  const noise: Noise = { paths, text: id => slots.get(id)! }
  const checks = [
    ...pairs.flatMap(p => [[p.trueStep, p.falseStep] as const, [p.trueStep, base] as const]),
    [p1.falseStep, p2.falseStep] as const,
  ]
  const results = new Map<string, Equivalence>()
  for (const [a, b] of checks) {
    const r = equivalent(fp(a), fp(b), noise)
    if (r === 'over_cap') return no('input_over_cap', a)
    results.set(`${a.exchangeId}\u0000${b.exchangeId}`, r)
  }
  const cmp = (a: QueryDiffExchange, b: QueryDiffExchange): Equivalence =>
    results.get(`${a.exchangeId}\u0000${b.exchangeId}`)!
  const bothErr = pairs.find(
    ({ trueStep: t, falseStep: f }) => !ok(t) && !ok(f) && cmp(t, f) === 'equal',
  )
  if (bothErr) return no('identical_error_envelopes', bothErr.falseStep)
  if (!ok(base)) return no('baseline_error', base)
  const diverges: boolean[] = []
  for (const { trueStep: t, falseStep: f } of pairs) {
    if (!ok(t) || cmp(t, base) !== 'equal') return no('true_not_baseline_equivalent', t)
    if (rawBody(t) === rawBody(f) && oc(t).status === oc(f).status)
      return no('identical_true_false', f)
    diverges.push(cmp(t, f) === 'differs')
  }
  if (!diverges[0] && !diverges[1]) return no('volatile_only_divergence', p1.falseStep)
  if (!diverges[0] || !diverges[1])
    return no('non_repeatable_pair', (diverges[0] ? p2 : p1).falseStep)
  if (cmp(p1.falseStep, p2.falseStep) !== 'equal') return no('false_arm_unstable', p2.falseStep)
  const falseKind = oc(p1.falseStep).kind
  if (vc === 'sqli_error') {
    return no(falseKind === 'error' ? 'error_only_evidence' : 'false_arm_not_error', p1.falseStep)
  }
  if (
    falseKind === 'error' ||
    falseKind === 'throttled' ||
    outcomeIsMalformedRefusal(oc(p1.falseStep))
  )
    return no('false_arm_error', p1.falseStep)
  // Confirmation precondition, checked last so every response-plane defect keeps its own reason code.
  if (operandsRepeat([t1, f1, t2, f2], hdrs.length) || operandsRepeat(concreteArms, 0))
    return no('same_request_repeats', p2.trueStep)
  if (operandTokenAsymmetric(p1.trueStep, p1.falseStep, ct1, cf1))
    return no('operand_token_asymmetry', p1.falseStep)
  if (operandTokenAsymmetric(p2.trueStep, p2.falseStep, ct2, cf2))
    return no('operand_token_asymmetry', p2.falseStep)
  return verdict('confirmed', p2.falseStep.exchangeId, vc)
}
