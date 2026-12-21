/**
 * C13-S1 `query-differential` oracle (pure, sync, fail-closed) for `sqli_boolean` / `sqli_error` / `nosqli`:
 * baseline plus TWO true/false pairs show `true ≈ baseline`, `true ≠ false` on non-volatile structure. Volatility is
 * drift only: JSON leaves that differ between same-polarity repeats, and text-token slots where those repeats drifted
 * (order-preserving Unicode sequences, `core/text/unicode-tokens.ts`). Never value shape, length or field-name lists.
 * C60: host order, request bodies and response bodies are read only through one sealed `EvidenceView`
 * (`outcome_oracle_exchanges`, legacy host-window custody): raw wire text wins over the host's pre-parsed records, and a
 * request whose raw JSON repeats a key or whose target is not one decodable query is never decoded (fail closed).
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
import type { AttestedExchangeRef } from '../../../shared/brands.ts'
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import type { EvidenceView, TimelineEpoch } from '../evidence-view/types.ts'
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
import type {
  QuotientCanary,
  RoundCanaries,
} from '../causal/effects/observational-quotient-effect.ts'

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
  /** QA-C60-D6BF58B14D: the host-minted operand words of each round (`round_1` = `pair1`); see `operandNotHostFresh`. */
  readonly roundCanaries: RoundCanaries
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
  response_duplicate_key:
    'an arm or baseline response repeats a JSON key (a last-wins fold hides a reading)',
  arms_not_nested:
    'true/false arms must carry host send order nested ABBA (t1<f1<f2<t2 or f1<t1<t2<f2)',
  same_request_arms: 'true and false arms sent identical requests',
  same_request_repeats:
    'an operand separating the true and false arms recurs across arms (each round needs freshly minted operands)',
  operand_token_asymmetry:
    'true and false arms differ in word-token, character or operator-pattern multisets (a search or input filter splits them)',
  operand_not_host_fresh:
    'a round lacks a distinct host-minted canary (>= 16 bits) carried by every arg that separates its arms, absent from the baseline, and the only words whose order differs between them',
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

/** A response as the sealed view shows it: the complete raw text and its JSON (`undefined` = not a JSON container). */
interface SealedResponse {
  readonly text: string
  readonly json: unknown
}

const scalarTag = (v: unknown): string => (v === null ? 'null' : typeof v)

/** Build the fingerprint; `null` when the body blows the node / depth / byte caps. */
function fingerprint(res: SealedResponse, outcome: TypedOutcome): Fingerprint | null {
  const shape: string[] = []
  const counts: string[] = []
  const leaves = new Map<string, string>()
  let text: string[] = []
  const { json } = res
  if (json === undefined) {
    if (res.text.length > MAX_BODY_CHARS) return null
    text = unicodeTokens(res.text)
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
function nestedArms(view: EvidenceView, arms: readonly QueryDiffExchange[]): boolean {
  const refs: AttestedExchangeRef[] = []
  for (const a of arms) {
    const r = view.ref(a.exchangeId)
    if ('kind' in r) return false // unsealed (unsequenced / status-less): never ordered
    refs.push(r)
  }
  const [t1, f1, t2, f2] = refs
  if (!t1 || !f1 || !t2 || !f2) return false
  const lt = (a: AttestedExchangeRef, b: AttestedExchangeRef): boolean =>
    view.order(a, b) === 'before'
  return (lt(t1, f1) && lt(f1, f2) && lt(f2, t2)) || (lt(f1, t1) && lt(t1, t2) && lt(t2, f2))
}

/** Serialized view; unserializable -> per-arm unique sentinel. */
function safeJson(v: unknown, id: string): string {
  try {
    return JSON.stringify(v ?? null) ?? 'null'
  } catch {
    return `\u0000unserializable:${id}`
  }
}

const headerMap = (ex: Pick<OperandRequest, 'headers'>): Map<string, string> => {
  const h = ex.headers && typeof ex.headers === 'object' ? ex.headers : {}
  return new Map(
    Object.entries(h).map(([k, v]) => [k.trim().toLowerCase(), String(v ?? '').trim()]),
  )
}

/** Predicate headers: one value per polarity, distinct from each other and the baseline (no nonces / sessions). */
function carrierHeaders(all: readonly OperandRequest[]): string[] {
  const hm = all.map(headerMap)
  return [...new Set(hm.flatMap(m => [...m.keys()]))].sort().filter(k => {
    const [b, t1, f1, t2, f2] = hm.map(m => m.get(k) ?? null)
    return t1 === t2 && f1 === f2 && new Set([b, t1, f1]).size === 3
  })
}

const requestKey = (ex: OperandRequest, hdrs: readonly string[]): string => {
  const h = hdrs.map(k => headerMap(ex).get(k) ?? null)
  const m = ex.method.trim().toUpperCase()
  return `${m} ${ex.pathAndQuery}\n${ex.body ?? ''}\n${safeJson(h, '')}`
}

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
interface OperandRequest {
  readonly method: string
  readonly pathAndQuery: string
  readonly headers: Readonly<Record<string, string>> | null | undefined
  /** Raw wire body text as the view sealed it (`undefined` = no body sent). */
  readonly body: string | undefined
}

const protocolRequest = (e: OperandRequest) => ({
  method: e.method,
  path: e.pathAndQuery,
  headers: e.headers ?? undefined,
  body: e.body,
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

const BODY_GROUP = '\u0000body'

/** A body the REST decoder turns into no arg leaves, as one opaque group text; `undefined` = none, null over cap. */
function opaqueBody(e: OperandRequest): string | undefined | null {
  const text = e.body ?? ''
  if (!text) return undefined
  const withBody = wireArgLeaves(e)
  const bare = wireArgLeaves({ ...e, body: undefined })
  if (!withBody || !bare) return null
  const rest = decodeProtocolRequest(protocolRequest(e)).transport === 'rest'
  return !rest || withBody.length === bare.length ? text : undefined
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
  const text = opaqueBody(e)
  if (text === null) return null
  if (text !== undefined) {
    byGroup.delete(BODY_GROUP)
    pushSymmetry(sample(BODY_GROUP), text)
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

/**
 * Per-round floor on the host-attested canary entropy: the weakest host mint (`booleanPair`, four-digit operands over
 * 81,000 draws) clears it. Both rounds draw independently, so a clean store must already carry two fresh draws in the
 * true arms' order (<= 2^-32 per stored phrase) for an order-sensitive match to split the arms.
 */
const ROUND_CANARY_FLOOR_BITS = 16

/** Group -> its concrete wire value (siblings JSON-encoded) and in-order word tokens (`\u0000` between siblings). */
type OrderedGroups = ReadonlyMap<
  string,
  { readonly raw: string; readonly tokens: readonly string[] }
>

function orderedGroups(e: OperandRequest, leaves: readonly ConcreteLeaf[]): OrderedGroups | null {
  const tokens = new Map<string, string[]>()
  for (const l of leaves) {
    const got = tokens.get(l.group)
    if (got) got.push('\u0000', ...unicodeTokens(l.value))
    else tokens.set(l.group, unicodeTokens(l.value))
  }
  const out = new Map(
    [...encodeGroups(leaves)].map(([g, raw]) => [g, { raw, tokens: tokens.get(g)! }]),
  )
  const body = opaqueBody(e)
  if (body === null) return null
  if (body !== undefined) out.set(BODY_GROUP, { raw: body, tokens: unicodeTokens(body) })
  return out
}

/**
 * QA-C60-D6BF58B14D: symmetry never stops an order-sensitive match (a phrase / substring search over `q w1 w2` vs
 * `q w2 w1` with `w1 w2` stored), so `true ≈ baseline`, `true ≠ false` holds with no predicate evaluated. Each round
 * needs its own host-minted canary (entropy >= the floor, words disjoint from the other round's and from every baseline
 * token) such that every arg group separating the round's arms carries each canary word on both arms and the two arms'
 * token sequences agree once canary words are masked: only fresh words no stored value carries change order, which
 * leaves evaluation as the one thing that can split the arms. Missing / model-supplied canaries fail closed.
 */
function operandNotHostFresh(
  base: OrderedGroups,
  rounds: readonly (readonly [OrderedGroups, OrderedGroups, QuotientCanary | undefined])[],
): boolean {
  const baseTokens = new Set([...base.values()].flatMap(g => g.tokens))
  const seen = new Set<string>()
  for (const [t, f, c] of rounds) {
    if (c?.kind !== 'host_minted' || !nonEmpty(c.value)) return true
    if (!(c.entropyBits >= ROUND_CANARY_FLOOR_BITS)) return true
    const fresh = new Set(unicodeTokens(c.value))
    if (fresh.size === 0 || [...fresh].some(w => baseTokens.has(w) || seen.has(w))) return true
    for (const w of fresh) seen.add(w)
    const masked = (ts: readonly string[]): string =>
      JSON.stringify(ts.map(w => (fresh.has(w) ? '' : w)))
    const separating = [...new Set([...t.keys(), ...f.keys()])].filter(
      g => t.get(g)?.raw !== f.get(g)?.raw,
    )
    if (separating.length === 0) return true
    for (const g of separating) {
      const [tg, fg] = [t.get(g)?.tokens ?? [], f.get(g)?.tokens ?? []]
      if ([...fresh].some(w => !tg.includes(w) || !fg.includes(w)) || masked(tg) !== masked(fg))
        return true
    }
  }
  return false
}

const QD_EPOCH: TimelineEpoch = Object.freeze({ id: 'query-differential-arms' })

/** One sealed view over the five reads (`null` = unsealable: an empty or duplicate id, already rejected upstream). */
function sealArms(all: readonly QueryDiffExchange[]): EvidenceView | null {
  try {
    return sealLiveEvidenceView({
      kind: 'outcome_oracle_exchanges',
      epoch: QD_EPOCH,
      custody: 'legacy_host_window',
      exchanges: all,
    })
  } catch (err) {
    if (err instanceof TypeError) return null
    throw err
  }
}

/**
 * A request plane with two readings: a target that is not one decodable query (malformed escape, second `?`) or a raw
 * JSON body repeating a key (a pre-parsed record keeps one copy, the server may read another). Never decoded.
 */
function requestContradicted(view: EvidenceView, ref: AttestedExchangeRef): boolean {
  if (!view.queryPairs(ref).ok) return true
  const walk = view.walkPayload(ref, 'request', null)
  return walk.kind === 'unwalked' && walk.fact.kind === 'contradicted'
}

/** The sealed request plane (raw body text, `undefined` = none sent); `null` when the body is unobserved (lossy). */
function sealedRequest(
  view: EvidenceView,
  ex: QueryDiffExchange,
  ref: AttestedExchangeRef,
): OperandRequest | null {
  const body = view.rawBodyText(ref, 'request')
  if ('kind' in body && body.suffix !== 'envelope_absent') return null
  const { method, pathAndQuery, requestHeaders: headers } = ex
  return { method, pathAndQuery, headers, body: 'kind' in body ? undefined : view.read(body) }
}

/**
 * The sealed response: complete raw text plus its JSON; `null` when truncated, absent or lossy (never empty).
 * QA-B5CBADA71 n3: `contradicted` when the raw JSON repeats a key (`responseJson` and `foldOutcome` read last-wins folds).
 */
function sealedResponse(
  view: EvidenceView,
  ref: AttestedExchangeRef,
): SealedResponse | 'contradicted' | null {
  const raw = view.rawBodyText(ref, 'response')
  if ('kind' in raw) return null
  const text = view.read(raw)
  const t = text.trim()
  if (!t.startsWith('{') && !t.startsWith('[')) return { text, json: undefined }
  const walk = view.walkPayload(ref, 'response', null)
  if (walk.kind === 'unwalked' && walk.fact.kind === 'contradicted') return 'contradicted'
  const json = view.responseJson(ref)
  return { text, json: 'kind' in json ? undefined : view.read(json) }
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
  const view = sealArms(all)
  if (!view) return verdict('malformed_input', null, vc)
  if (!nestedArms(view, all.slice(1))) return no('arms_not_nested', p2.trueStep)
  const refs: AttestedExchangeRef[] = []
  for (const e of all) {
    const r = view.ref(e.exchangeId)
    if ('kind' in r) return verdict('malformed_input', null, vc) // the baseline is unsealed
    refs.push(r)
  }
  const off = all.find(e => routeKey(e) !== routeKey(base))
  if (off) return no('route_mismatch', off)
  const contradictedAt = all.findIndex((_, i) => requestContradicted(view, refs[i]!))
  if (contradictedAt >= 0) return no('operation_unobserved', all[contradictedAt]!)
  const reqs = new Map<string, OperandRequest>()
  for (const [i, e] of all.entries()) {
    const r = sealedRequest(view, e, refs[i]!)
    if (!r) return no('operation_unobserved', e)
    reqs.set(e.exchangeId, r)
  }
  const rq = (e: QueryDiffExchange): OperandRequest => reqs.get(e.exchangeId)!
  // C-BIND-2: every arm runs the baseline's decoded operation (single-endpoint GraphQL / JSON-RPC share one path),
  // decoded from the sealed raw wire body (an absent origin is the empty origin on every arm alike).
  const recorded = (e: QueryDiffExchange) => {
    const { method, pathAndQuery, headers: requestHeaders, body: requestBody } = rq(e)
    return { origin: e.origin ?? '', method, pathAndQuery, requestHeaders, requestBody }
  }
  const arms = all.slice(1)
  const op = bindEvidence(arms.map(e => operationRequirement(recorded(base), recorded(e))))
  const opCode = operationBindingSuffix(op)
  if (opCode) return no(opCode, !op.bound && 'index' in op ? arms[op.index]! : base)
  const pairs = [p1, p2]
  const hdrs = carrierHeaders(all.map(rq))
  const key = (e: QueryDiffExchange): string => requestKey(rq(e), hdrs)
  const sameReq = pairs.find(p => key(p.trueStep) === key(p.falseStep))
  if (sameReq) return no('same_request_arms', sameReq.falseStep)
  const replay = pairs.find(p => key(p.trueStep) === key(base))
  if (replay) return no('true_arm_replays_baseline', replay.trueStep)
  const [bl, t1, f1, t2, f2] = all.map(e => argGroups(rq(e)))
  const [cb, ct1, cf1, ct2, cf2] = all.map(e => concreteArgLeaves(rq(e)))
  if (!bl || !t1 || !f1 || !t2 || !f2 || !cb || !ct1 || !cf1 || !ct2 || !cf2)
    return no('input_over_cap', base)
  if (dslCarrierRewritten(cb, [ct1, ct2])) return no('intentional_query_dsl_slot', base)
  // R3-05 C53 review: freshness must also hold on the concrete groups the DSL guard reads, else a true arm that only
  // re-serializes the baseline JSON carrier is wire-fresh yet rewrites no concrete group the guard ever checks.
  const concreteArms = [ct1, cf1, ct2, cf2].map(c => encodeGroups(c))
  const outcomes = new Map(all.map(e => [e.exchangeId, foldOutcome(e)] as const))
  const oc = (e: QueryDiffExchange): TypedOutcome => outcomes.get(e.exchangeId)!
  const fps = new Map<string, Fingerprint>()
  const texts = new Map<string, string>()
  for (const [i, e] of all.entries()) {
    const res = sealedResponse(view, refs[i]!)
    if (res === 'contradicted') return no('response_duplicate_key', e)
    const f = res && fingerprint(res, oc(e))
    if (!res || !f) return no('input_over_cap', e)
    fps.set(e.exchangeId, f)
    texts.set(e.exchangeId, res.text)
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
    if (texts.get(t.exchangeId) === texts.get(f.exchangeId) && oc(t).status === oc(f).status)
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
  if (operandTokenAsymmetric(rq(p1.trueStep), rq(p1.falseStep), ct1, cf1))
    return no('operand_token_asymmetry', p1.falseStep)
  if (operandTokenAsymmetric(rq(p2.trueStep), rq(p2.falseStep), ct2, cf2))
    return no('operand_token_asymmetry', p2.falseStep)
  const og = all.map((e, i) => orderedGroups(rq(e), [cb, ct1, cf1, ct2, cf2][i]!))
  if (!og.every(g => g !== null)) return no('input_over_cap', base)
  const rc: Partial<RoundCanaries> = input.roundCanaries ?? {}
  if (
    operandNotHostFresh(og[0]!, [
      [og[1]!, og[2]!, rc.round_1],
      [og[3]!, og[4]!, rc.round_2],
    ])
  )
    return no('operand_not_host_fresh', p2.trueStep)
  return verdict('confirmed', p2.falseStep.exchangeId, vc)
}
