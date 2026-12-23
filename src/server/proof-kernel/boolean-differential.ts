/** Proof Kernel — Boolean-Pair Binding & Differential Verification (`R3-17`). */
import { createHash, createHmac, randomInt, randomUUID } from 'node:crypto'
import { flattenJson, isBooleanDifferentialEchoOnly } from './reflection.ts'
import {
  RFC_CREDENTIAL_HEADERS,
  RFC_REQUEST_CREDENTIAL_HEADERS,
  TRACE_CORRELATION_REQUEST_HEADERS,
} from '../core/http/credential-headers.ts'
import {
  booleanDivergenceIsDriftOrEcho,
  type BooleanExactnessRound,
} from './boolean-baseline-exactness.ts'
import {
  jsonParamHits,
  legacyLeafKey,
  maskJsonLeaf,
  maskRawJsonLeaf,
  parseIndexedJsonPath,
  type JsonPathSegment,
} from './json-leaf-path.ts'
import type { ImpactAssessment, ImpactStep } from '../kernel/ir/oracle-invariants-types.ts'
import { booleanBaseClauseRejection } from '../kernel/support/boolean-base-scalar.ts'
import {
  type DecodedKeyReading,
  type DecodedPair,
  decodedKeyReadings,
  decodeUrlencodedPlane,
  mergeDecodedReadings,
  readDecodedKey,
  readingOfValues,
  UNREADABLE_KEY,
} from '../kernel/support/decoded-request-plane.ts'
import { sealLiveEvidenceView } from '../kernel/evidence-view/seal.ts'
import { isHttp2xx } from '../kernel/fact-graph/predicates.ts'
import { normalizedReadTarget } from '../kernel/support/impact-target.ts'
import { sameEntryOperation } from '../kernel/support/observed-operation.ts'
import {
  exchangeIsPostRedirectGet,
  exchangeNamesCreatedLocation,
  foldStatus,
  outcomeIsAuthDenial,
  outcomeIsOk,
} from '../kernel/support/typed-outcome.ts'
import type {
  BooleanPairArm,
  BooleanPairStyle,
  HostBooleanPairVerifier,
  HostMintedBooleanPairChallengeBase,
  HostStampedBooleanPairBase,
  ReceiptTranscriptEntry,
  SqlBooleanBreakout,
} from '../kernel/ir/proof-receipt-types.ts'

export type { SqlBooleanBreakout }

export interface NormalizedSqlBooleanBreakout {
  readonly closeParens: string
  readonly castType: string
  readonly commentTail: string
  readonly framing: string
}

export interface HostBooleanPairBinding {
  challengeId?: string
  baseValue: string
  trueValue: string
  falseValue: string
  style?: BooleanPairStyle
  sqlBreakout?: SqlBooleanBreakout
}
export interface BooleanDifferentialArm {
  status: number | null
  method?: string
  origin?: string | null
  persona?: string | null
  authDigest?: string | null
  pathAndQuery?: string | undefined
  requestJson?: unknown
  requestBody?: string
  requestHeaders?: Record<string, string> | null
  json?: unknown
  body?: string
}
export interface BooleanDifferentialRound {
  baseline?: BooleanDifferentialArm
  control: BooleanDifferentialArm
  probe: BooleanDifferentialArm
  hostPair?: HostBooleanPairBinding | null
}
export interface BooleanDifferentialAssessment extends ImpactAssessment {
  evidence: {
    rounds: number
    stable: boolean
    controlStable: boolean
    probeStable: boolean
    requestShapeMismatch: boolean
    serverErrors: boolean
    echoedOnly: boolean
    predicateContrast: boolean
    changedPaths: string[]
    echoPaths: string[]
    hasBaseline?: boolean
    baselineStable?: boolean
    trueMatchesBaseline?: boolean
    baseBindingMismatch?: boolean
    statusClassMismatch?: boolean
  }
}
export interface ParsedBooleanPredicate {
  baseValue: string
  predicateClause: string
  predicatePrefix: string
  skeleton: string
  quoteDelimiter: '' | "'" | '"'
  combinator: 'AND' | 'OR' | '&&' | '||' | ''
  comparisonKind: 'numeric' | 'string' | 'unclosed_string' | 'literal'
  operator: string
  arithmeticOp: '+' | '-' | null
  negated: boolean
  operands: readonly string[]
  rawLength: number
  operandCharClass: string
  clauseCharClass: string
  leadingOperand: string | null
  truth: boolean
}
export type CanonicalPredicateSkeleton = ParsedBooleanPredicate
export interface BooleanTriangleBindingResult {
  ok: boolean
  param: string | null
  baseValue: string | null
  trueArm: 'armA' | 'armB' | null
  code: 'ok' | 'param' | 'shape' | 'predicate' | 'base_binding' | 'skeleton'
  reason: string
  pathSegmentIndex: number | null
  skeleton?: string | null
  trueArmLength?: number
  falseArmLength?: number
  /** Bound true / false predicate values (Oracle Shape #7: a second round must re-instantiate both predicates). */
  trueArmValue?: string
  falseArmValue?: string
}
export interface HostMintedBooleanPairLike {
  readonly baseValue: string
  readonly trueValue: string
  readonly falseValue: string
  readonly style?: BooleanPairStyle
  readonly sqlBreakout?: SqlBooleanBreakout
}
export interface StampedBooleanPairRoundInput<
  E extends ReceiptTranscriptEntry,
  S extends HostStampedBooleanPairBase,
  C extends HostMintedBooleanPairChallengeBase,
> {
  baseline?: E
  armA: E
  armB: E
  param: string
  requireBaseline: boolean
  requireArmATrue?: boolean
  oracle: HostBooleanPairVerifier<S, C>
  /** R4-C-1: the host-minted per-exchange boolean-pair stamp recorded on `entry` (the receipt layer owns the field). */
  stampOf: (entry: E) => S | undefined
  targetOrigin: string
  runId?: string
  extractParam: (entry: E, param: string) => string | null
  normalizeOrigin: (origin: string) => string
  exactPathnameOf: (pathAndQuery: string) => string
}

/** Per-exchange volatile headers: RFC credential carriers, trace / correlation ids and the RFC 9110 `Date` stamp. */
export const BOOLEAN_VOLATILE_HEADERS: ReadonlySet<string> = new Set([
  ...RFC_CREDENTIAL_HEADERS,
  ...TRACE_CORRELATION_REQUEST_HEADERS,
  'date',
])
/** Request auth carriers folded into the auth digest: the RFC request credential carriers plus `X-Api-Key`. */
export const AUTH_HDRS: ReadonlySet<string> = new Set([
  ...RFC_REQUEST_CREDENTIAL_HEADERS,
  'x-api-key',
])
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i
const MAX_PREDICATE_INPUT_LEN = 4096
const NUM_PRED_RE =
  /(\bNOT\s+)?(\(\s*)?(\d{1,12})(\s*)(==|=|!=|<>)(\s*)(\d{1,12})(?:(\s*)([+-])(\s*)(\d{1,12}))?\s*$/i
const STR_PRED_RE =
  /(\bNOT\s+)?(\(\s*)?(['"])([^'"]{0,64})\3(\s*)(==|=|!=|<>)(\s*)(['"])([^'"]{0,64})\8\s*$/i
const UNCLOSED_STR_RE =
  /(\bNOT\s+)?(\(\s*)?(['"])([^'"]{0,64})\3(\s*)(==|=|!=|<>)(\s*)\3([^'"]{0,64})$/i
const LIT_PRED_RE = /(\bNOT\s+)?(\(\s*)?(TRUE|FALSE)\s*$/i
const INLINE_CMT_RE = /\/\*[^*]{0,128}\*\/\s*$/
const SQL_BREAKOUT_CLOSE_PARENS_RE = /^\)*$/
const SQL_BREAKOUT_CAST_TYPE_RE = /^[A-Za-z_][A-Za-z_0-9]*(?:\.[A-Za-z_][A-Za-z_0-9]*)*$/
const SQL_BREAKOUT_CAST_SUFFIX_RE = /::[A-Za-z_][A-Za-z_0-9]*(?:\.[A-Za-z_][A-Za-z_0-9]*)*$/
const SQL_BREAKOUT_COMMENT_TAIL_RE = /^(?:|-- ?|#|\/\*)$/
const HOST_PAIR_OPERAND_RE = /^[1-9][0-9]{3}$/
const STYLE_QUOTE: Readonly<Record<BooleanPairStyle, string>> = {
  numeric: '',
  single_quote: "'",
  double_quote: '"',
}
const STANDALONE_EMPTY_BASE_PRED_RE =
  /^\s*(?:['")]*\s*(?:AND|OR|&&|\|\|)\s*)?(?:NOT\s+)?\(?\s*(?:\d+\s*(?:==|=|!=|<>)\s*\d+(?:\s*[+-]\s*\d+)?|['"][^'"]*['"]\s*(?:==|=|!=|<>)\s*['"][^'"]*['"]?|(?:TRUE|FALSE))\s*\)?\s*(?:--[^\r\n]*|#[^\r\n]*|\/\*[\s\S]*?\*\/)?\s*$/i
const XML_TAG_RE = /^[a-z_][\w:.-]*$/
const INJ = '{{injected}}'
const BODY_CAP = 65536

const leafOf = (p: string) => p.split('.').pop() ?? p
const asciiLower = (s: string) => s.replace(/[A-Z]/g, c => c.toLowerCase())
const trimR = (s: string) => s.replace(/[ \t\r\n]+$/, '')
const triDiff = (a: unknown, b: unknown, c: unknown) => a !== b || a !== c || b !== c
const allEq = (xs: readonly string[]) => new Set(xs).size === 1
const parseUrl = (pq?: string) => {
  if (!pq) return null
  try {
    return new URL(pq, 'http://kovo.invalid')
  } catch {
    return null
  }
}
/**
 * ADT-C Part 2: every query / form plane reads through the one kernel `decodeUrlencodedPlane` (`%XX`-decoded, `+` a
 * space as the WHATWG urlencoded parser reads it, or literal per RFC 3986). A malformed escape is `null` (unreadable,
 * never its raw spelling); a repeated key keeps every pair in wire order (never last-wins).
 */
const pairsOf = (text: string, plus: 'form' | 'literal'): readonly DecodedPair[] | null => {
  const r = decodeUrlencodedPlane(text, plus)
  return r.kind === 'pairs' ? r.pairs : null
}
const formPairs = (text: string) => pairsOf(text, 'form')
// R3-05: the RFC 3986 literal-`+` reading (keeping any leading `?`) beside the WHATWG one so `+` / `%20` / `%2B` never alias.
const literalFormPairs = (text: string) => pairsOf(text, 'literal')
const queryPairs = (u: URL) => formPairs(u.search.slice(1))
const literalQueryPairs = (u: URL) => literalFormPairs(u.search.slice(1))
const stripAllLeadingQ = (s: string): string => {
  let i = 0
  while (i < s.length && s[i] === '?') i += 1
  return i > 0 ? s.slice(i) : s
}
/** Leading-`?`-stripped variants (WHATWG `URLSearchParams` 1-`?` strip and greedy strip) when `raw` leads with `?`. */
const strippedQVariants = (raw: string): readonly string[] => {
  if (!raw.startsWith('?')) return []
  const one = raw.slice(1),
    all = stripAllLeadingQ(raw)
  return all === one ? [one] : [one, all]
}
const segHasEq = (raw: string): readonly boolean[] =>
  raw
    .split('&')
    .filter(s => s.length > 0)
    .map(s => s.includes('='))
/**
 * R3-05: shape a urlencoded plane under both `+` readings and, when `raw` leads with `?`, its leading-`?`-stripped
 * readings too, so moving `?k=v` into/out of position 0, encoding it as `%3F`, or dropping `=` (`flag=` vs `flag`)
 * never aliases across arms.
 */
const shapeUrlencodedPlane = (raw: string, mask: string | null): string => {
  const sp = formPairs(raw),
    lp = literalFormPairs(raw)
  if (!sp || !lp) return `malformed:${randomUUID()}`
  const eq = segHasEq(raw)
  let out = `${sortedParams(sp, mask, eq)}\u0000${sortedParams(lp, mask, eq)}`
  for (const sv of strippedQVariants(raw)) {
    const svSp = formPairs(sv),
      svLp = literalFormPairs(sv)
    if (!svSp || !svLp) return `malformed:${randomUUID()}`
    const svEq = segHasEq(sv)
    out += `\u0000q:${sortedParams(svSp, mask, svEq)}\u0000${sortedParams(svLp, mask, svEq)}`
  }
  return out
}
/**
 * R3-05: fail closed when stripping leading `?` (as WHATWG `URLSearchParams` does) duplicates or introduces any looked-up
 * key that was absent on the unstripped plane (`?id=allow&id=1`, `??id=allow&id=1`, cross-plane `?id=allow`).
 */
const strippedQKeyError = (
  raw: string,
  sp: readonly DecodedPair[],
  lp: readonly DecodedPair[],
  keys: readonly string[],
): DecodedKeyReading | null => {
  for (const sv of strippedQVariants(raw)) {
    const svSp = formPairs(sv),
      svLp = literalFormPairs(sv)
    if (!svSp || !svLp) return UNREADABLE_KEY
    for (const k of keys) {
      const rW = readDecodedKey(svSp, k),
        rL = readDecodedKey(svLp, k)
      if (rW.kind === 'unreadable' || rW.kind === 'ambiguous_duplicate') return rW
      if (rL.kind === 'unreadable' || rL.kind === 'ambiguous_duplicate') return rL
      if (
        (rW.kind === 'single' && readDecodedKey(sp, k).kind === 'absent') ||
        (rL.kind === 'single' && readDecodedKey(lp, k).kind === 'absent')
      )
        return UNREADABLE_KEY
    }
  }
  return null
}
// Stable sort by case-folded key only: a repeated key's value order (including case variants like `TAG`/`tag`) stays
// in the shape (last-wins / case-insensitive servers read it, BH79 / R3-05).
// Re-encode each pair so a decoded `&`/`=` cannot alias a split pair once the order is kept (R3-05); every occurrence
// of `mask` masks in place, so a repeated injected key keeps its count (FIX-QA-08B119959: never `set()`-collapsed).
const sortedParams = (sp: Iterable<DecodedPair>, mask: string | null, hasEq?: readonly boolean[]) =>
  [...sp]
    .map((pair, i) => [pair[0], pair[1], hasEq ? (hasEq[i] ?? true) : true] as const)
    .sort(([a], [b]) => {
      const la = a.toLowerCase(),
        lb = b.toLowerCase()
      return la < lb ? -1 : la > lb ? 1 : 0
    })
    .map(([k, v, eq]) =>
      !eq
        ? encodeURIComponent(k)
        : `${encodeURIComponent(k)}=${k === mask ? INJ : encodeURIComponent(v)}`,
    )
    .join('&')
const isFormUrlEncodedHeader = (headers?: Record<string, string> | null): boolean =>
  Object.entries(headers ?? {}).some(
    ([k, val]) =>
      k.trim().toLowerCase() === 'content-type' &&
      typeof val === 'string' &&
      (val.split(';', 1)[0] ?? '').trim().toLowerCase() === 'application/x-www-form-urlencoded',
  )
const UNREAD: unique symbol = Symbol('unread_request_body')
const ARM_EPOCH = Object.freeze({ id: 'boolean-differential-arm' })
/**
 * C60: an arm's request body through one sealed view: the wire text (raw text wins; a pre-parsed record only as its
 * JSON encoding) trimmed, plus its one JSON reading (`undefined` = not JSON). `null` = no body. A body the view cannot
 * show whole (lossy record, unsealable arm) or whose JSON has no single reading (a repeated key) is `UNREAD`.
 */
function armBody(arm: BooleanDifferentialArm) {
  let view
  try {
    // Request body planes only: every other exchange field is overridden (the spread never reads a custody field).
    view = sealLiveEvidenceView({
      kind: 'outcome_oracle_exchanges',
      epoch: ARM_EPOCH,
      custody: 'legacy_host_window',
      exchanges: [{ ...arm, exchangeId: 'arm', seq: 0, method: '', pathAndQuery: '/', status: 0 }],
    })
  } catch (err) {
    if (err instanceof TypeError) return UNREAD
    throw err
  }
  const ref = view.ref('arm')
  if ('kind' in ref) return UNREAD
  const raw = view.rawBodyText(ref, 'request')
  if ('kind' in raw) return raw.suffix === 'envelope_absent' ? null : UNREAD
  const text = view.read(raw).trim()
  let json: unknown
  try {
    json = JSON.parse(text)
  } catch (err) {
    if (err instanceof SyntaxError) return { text, json: undefined }
    throw err
  }
  // A JSON body credits only a view-decoded single reading (a walk ceiling still decoded one, with no repeated key).
  const walk = view.walkPayload(ref, 'request', null)
  return walk.kind !== 'unwalked' || walk.fact.suffix === 'walk_ceiling' ? { text, json } : UNREAD
}
const pairDir = (hp: HostMintedBooleanPairLike, a: string, b: string) =>
  a === hp.trueValue && b === hp.falseValue
    ? 'true'
    : a === hp.falseValue && b === hp.trueValue
      ? 'false'
      : null

export function sortedCharMultiset(value: string): string {
  return [...value].sort().join('')
}
export function hasEqualLengthAndCharMultiset(a: string, b: string): boolean {
  return a.length === b.length && a !== b && sortedCharMultiset(a) === sortedCharMultiset(b)
}

function resolveSqlBooleanBreakout(
  style: BooleanPairStyle | undefined,
  sqlBreakout: SqlBooleanBreakout | null | undefined,
): NormalizedSqlBooleanBreakout | null {
  if (style !== 'numeric' && style !== 'single_quote' && style !== 'double_quote') return null
  if (!sqlBreakout || typeof sqlBreakout !== 'object' || Array.isArray(sqlBreakout)) return null
  const { closeParens: rawClose, castType: rawCast, commentTail: rawComment } = sqlBreakout
  if (
    (rawClose !== undefined && typeof rawClose !== 'string') ||
    (rawCast !== undefined && typeof rawCast !== 'string') ||
    (rawComment !== undefined && typeof rawComment !== 'string')
  )
    return null
  const closeParens = rawClose ?? ''
  const castType = rawCast ?? ''
  const needsComment = style !== 'numeric' || castType !== '' || closeParens !== ''
  const commentTail = rawComment ?? (needsComment ? '--' : '')
  const quote = STYLE_QUOTE[style]
  // Comment-free quoted frame = quote-balanced (the query's own closing quote ends the last operand); a closed paren
  // could never rebalance without a comment, so that combination fails closed.
  if (
    !SQL_BREAKOUT_CLOSE_PARENS_RE.test(closeParens) ||
    (castType !== '' && !SQL_BREAKOUT_CAST_TYPE_RE.test(castType)) ||
    !SQL_BREAKOUT_COMMENT_TAIL_RE.test(commentTail) ||
    (quote !== '' && commentTail === '' && closeParens !== '')
  )
    return null
  const framing = `${quote}${castType ? `::${castType}` : ''}${closeParens}`
  return { closeParens, castType, commentTail, framing }
}

export function buildBooleanPairChallengeBase(
  baseValue: string,
  options: {
    style?: BooleanPairStyle
    sqlBreakout?: SqlBooleanBreakout
    param?: string | null
    deterministicKey?: string
  } = {},
): HostMintedBooleanPairChallengeBase {
  if (typeof baseValue !== 'string' || baseValue.trim().length === 0) {
    throw new Error(
      'mintBooleanPair requires a non-empty baseValue (empty-base standalone predicates are forbidden).',
    )
  }
  const style: BooleanPairStyle = options.style ?? 'numeric'
  const breakout =
    options.sqlBreakout !== undefined ? resolveSqlBooleanBreakout(style, options.sqlBreakout) : null
  if (options.sqlBreakout !== undefined && !breakout) {
    throw new Error('mintBooleanPair requires valid SQL breakout framing.')
  }
  const storedBreakout: SqlBooleanBreakout | undefined = breakout
    ? Object.freeze({
        ...(breakout.closeParens ? { closeParens: breakout.closeParens } : {}),
        ...(breakout.castType ? { castType: breakout.castType } : {}),
        ...(options.sqlBreakout?.commentTail !== undefined
          ? { commentTail: breakout.commentTail }
          : {}),
      })
    : undefined
  let lead: number, x: number, y: number, tail: number, challengeId: string
  const mintedAtMs = 0
  if (options.deterministicKey) {
    const breakoutKey = breakout
      ? `\0${breakout.closeParens}\0${breakout.castType}\0${breakout.commentTail}`
      : ''
    const digest = createHmac('sha256', 'kovo-floor-boolean-pair-v1')
      .update(
        `${options.deterministicKey}\0${baseValue}\0${style}\0${options.param ?? ''}${breakoutKey}`,
        'utf8',
      )
      .digest()
    lead = (digest[0]! % 9) + 1
    x = digest[1]! % 10
    y = (x + 1 + (digest[2]! % 9)) % 10
    tail = digest[3]! % 100
    challengeId = `bool_${digest.subarray(0, 16).toString('hex')}`
  } else {
    lead = randomInt(1, 10)
    x = randomInt(0, 10)
    y = (x + randomInt(1, 10)) % 10
    tail = randomInt(0, 100)
    challengeId = `bool_${randomUUID()}`
  }
  // Pattern-symmetric arms (Run 3 CWE-89 FP v3): true `a=a AND b=b`, false `a=b AND b=a`; see `verifyHostBooleanPairShape`.
  const t2 = `${tail}`.padStart(2, '0')
  const [a, b] = [`${lead}${x}${t2}`, `${lead}${y}${t2}`]
  const frame = hostPairFrame(style, breakout)
  if (!frame) throw new Error('mintBooleanPair requires a supported style.')
  const trueSuffix = hostPairSuffix(frame, [a, a, b, b])
  const falseSuffix = hostPairSuffix(frame, [a, b, b, a])
  return {
    challengeId,
    baseValue,
    style,
    ...(storedBreakout !== undefined ? { sqlBreakout: storedBreakout } : {}),
    ...(options.param !== undefined ? { param: options.param } : {}),
    trueSuffix,
    falseSuffix,
    trueValue: `${baseValue}${trueSuffix}`,
    falseValue: `${baseValue}${falseSuffix}`,
    mintedAtMs,
  }
}

interface HostPairFrame {
  readonly lead: string
  readonly quote: string
  /** Closing quote of the last operand; `''` in a quote-balanced frame (the query's trailing quote closes it). */
  readonly close: string
  readonly tail: string
}

/**
 * Breakout: framing / bare operands / comment tail; quoted: `' AND 'a'='b' AND 'c'='d'--`; numeric: ` AND a=b AND c=d`;
 * quoted breakout with `commentTail: ''` (quote-balanced, comment-free): `'[::cast] AND 'a'='b' AND 'c'='d`.
 */
function hostPairFrame(
  style: BooleanPairStyle | undefined,
  breakout: NormalizedSqlBooleanBreakout | null,
): HostPairFrame | null {
  if (style !== 'numeric' && style !== 'single_quote' && style !== 'double_quote') return null
  const q = STYLE_QUOTE[style]
  if (breakout && q && !breakout.commentTail)
    return { lead: breakout.framing, quote: q, close: '', tail: '' }
  if (breakout) return { lead: breakout.framing, quote: '', close: '', tail: breakout.commentTail }
  return { lead: q, quote: q, close: q, tail: q ? '--' : '' }
}

type HostPairOperands = readonly [string, string, string, string]
const hostPairSuffix = (f: HostPairFrame, [w, x, y, z]: HostPairOperands): string => {
  const q = f.quote
  return `${f.lead} AND ${q}${w}${q}=${q}${x}${q} AND ${q}${y}${q}=${q}${z}${f.close}${f.tail}`
}

/**
 * Exact host-minted pair shape (Run 3 CWE-89 FP v3): two equalities over two 4-digit operands `a != b` that share the
 * leading digit and the trailing two digits (they differ only in the second digit); true `a=a AND b=b`, false
 * `a=b AND b=a`. Both arms carry the same byte length, character multiset, word-token multiset, `pg_trgm` trigram
 * multiset (also across the `=` / ` AND ` boundaries) and operator adjacency (two operand-equals-operand comparisons,
 * one ` AND `, no `<` / `>` / `-`), so no character, token, trigram or comparison-pattern filter can refuse one arm
 * only. Re-derives both arms byte-for-byte from the stored style / breakout; any other layout fails closed.
 */
export function verifyHostBooleanPairShape(
  pair: HostMintedBooleanPairLike,
): { ok: true } | { ok: false; reason: string } {
  const bad = { ok: false as const, reason: 'Invalid host-minted boolean pair shape.' }
  const breakout =
    pair.sqlBreakout !== undefined ? resolveSqlBooleanBreakout(pair.style, pair.sqlBreakout) : null
  const frame = hostPairFrame(pair.style ?? 'numeric', breakout)
  if (!frame || (pair.sqlBreakout !== undefined && !breakout) || !pair.baseValue.trim()) return bad
  const q = frame.quote
  const head = `${pair.baseValue}${frame.lead} AND ${q}`
  const foot = `${frame.close}${frame.tail}`
  const t = pair.trueValue
  if (!t.startsWith(head) || !t.endsWith(foot) || t.length < head.length + foot.length) return bad
  const conj = t.slice(head.length, t.length - foot.length).split(`${q} AND ${q}`)
  if (conj.length !== 2) return bad
  const [[a = '', a2 = '', ...ra] = [], [b = '', b2 = '', ...rb] = []] = conj.map(c =>
    c.split(`${q}=${q}`),
  )
  if (ra.length || rb.length || a !== a2 || b !== b2 || a === b) return bad
  if (!HOST_PAIR_OPERAND_RE.test(a) || !HOST_PAIR_OPERAND_RE.test(b)) return bad
  if (a[0] !== b[0] || a.slice(2) !== b.slice(2)) return bad
  const ok =
    t === `${pair.baseValue}${hostPairSuffix(frame, [a, a, b, b])}` &&
    pair.falseValue === `${pair.baseValue}${hostPairSuffix(frame, [a, b, b, a])}` &&
    hasEqualLengthAndCharMultiset(t, pair.falseValue)
  return ok ? { ok: true } : bad
}
export function stepToBooleanArm(s: ImpactStep): BooleanDifferentialArm {
  const arm: BooleanDifferentialArm = {
    status: s.status,
    method: s.method,
    persona: s.actor.handle ?? null,
    pathAndQuery: s.pathAndQuery ?? s.route,
    requestHeaders: s.requestHeaders ?? null,
  }
  for (const k of ['requestJson', 'requestBody', 'json', 'body'] as const)
    if (s[k] !== undefined) arm[k] = s[k] as never
  return arm
}

function charClassSig(text: string): string {
  let lo = '',
    hi = '',
    dg = '',
    na = ''
  const sym: string[] = []
  for (let i = 0; i < text.length; i += 1) {
    const c = text.charCodeAt(i)
    if (c >= 97 && c <= 122) lo = 'L'
    else if (c >= 65 && c <= 90) hi = 'U'
    else if (c >= 48 && c <= 57) dg = 'D'
    else {
      if (c > 127) na = 'N'
      sym.push(text[i]!)
    }
  }
  return `${lo}${hi}${dg}${na}|${sym.sort().join('')}`
}

function stripTrailingSeps(text: string) {
  let rest = text,
    stripped = false
  for (let i = 0; i < 4; i += 1) {
    const t = trimR(rest)
    if (t.length !== rest.length) {
      rest = t
      stripped = true
    }
    const m = INLINE_CMT_RE.exec(rest)
    if (m) {
      rest = rest.slice(0, m.index)
      stripped = true
      continue
    }
    break
  }
  return { rest, stripped }
}

interface TrailingCmp {
  idx: number
  truth: boolean
  lit: boolean
  lead: string | null
  neg: boolean
  kind: ParsedBooleanPredicate['comparisonKind']
  op: string
  arith: '+' | '-' | null
  ops: string[]
  pre: string
  skel: string
}

function matchTrailingComparison(expr: string): TrailingCmp | null {
  const cmp = (op: string, eq: boolean) => (op === '!=' || op === '<>' ? !eq : eq)
  const mk = (
    m: RegExpExecArray,
    raw: boolean,
    kind: TrailingCmp['kind'],
    op: string,
    ops: string[],
    skel: string,
    lead: string | null = null,
    arith: '+' | '-' | null = null,
    lit = false,
  ): TrailingCmp => ({
    idx: m.index,
    truth: Boolean(m[1]) ? !raw : raw,
    lit,
    lead,
    neg: Boolean(m[1]),
    kind,
    op,
    arith,
    ops,
    pre: `${m[1] ?? ''}${m[2] ?? ''}`,
    skel,
  })
  const nm = NUM_PRED_RE.exec(expr)
  if (nm) {
    const [, , , l, w1 = '', op, w2 = '', r, w3 = '', a, w4 = '', d] = nm
    const ar = (a as '+' | '-' | undefined) ?? null
    const rv = Number(r) + (ar && d ? (ar === '-' ? -Number(d) : Number(d)) : 0)
    const sk =
      ar && d ? `<NUM>${w1}${op}${w2}<NUM>${w3}${ar}${w4}<NUM>` : `<NUM>${w1}${op}${w2}<NUM>`
    return mk(
      nm,
      cmp(op!, Number(l) === rv),
      'numeric',
      op!,
      d ? [l!, r!, d] : [l!, r!],
      sk,
      l!,
      ar,
    )
  }
  const sm = STR_PRED_RE.exec(expr),
    um = sm ? null : UNCLOSED_STR_RE.exec(expr),
    m = sm ?? um
  if (m) {
    const [, , , q1, l, w1 = '', op, w2 = ''] = m
    const r = sm ? m[9]! : m[8]!,
      skR = sm ? `${m[8]}<STR>${m[8]}` : `${q1}<STR>`
    return mk(
      m,
      cmp(op!, l === r),
      sm ? 'string' : 'unclosed_string',
      op!,
      [l!, r],
      `${q1}<STR>${q1}${w1}${op}${w2}${skR}`,
    )
  }
  const lm = LIT_PRED_RE.exec(expr)
  return lm
    ? mk(lm, lm[3]!.toLowerCase() === 'true', 'literal', '', [lm[3]!], '<BOOL>', null, null, true)
    : null
}

function parseBooleanPredicateCore(
  text: string,
  allowCompound: boolean,
  allowStandalone = false,
  fullRaw?: string,
): ParsedBooleanPredicate | null {
  if (!text || text.length > MAX_PREDICATE_INPUT_LEN) return null
  let expr = trimR(trimR(text).replace(/;$/, ''))
  for (let i = 0; i < 3 && expr.endsWith(')'); i += 1) expr = trimR(expr.slice(0, -1))
  const m = matchTrailingComparison(expr)
  if (!m) return null
  const prefix = expr.slice(0, m.idx),
    raw = fullRaw ?? text,
    tail = raw.slice(expr.length)
  let base = '',
    clause = raw,
    pre = m.pre,
    quote: '' | "'" | '"' = ''
  let comb: ParsedBooleanPredicate['combinator'] = '',
    lead: string | null = m.lead
  if (!prefix.trim()) {
    if (!allowStandalone || m.lit || prefix.length > 0) return null
  } else {
    const ac = stripTrailingSeps(prefix),
      cm = /(AND|OR|&&|\|\|)$/i.exec(ac.rest)
    if (!cm) return null
    comb = cm[1]!.toUpperCase() as 'AND' | 'OR' | '&&' | '||'
    const isWord = comb === 'AND' || comb === 'OR'
    if (isWord && !ac.stripped && !expr.slice(m.idx).startsWith('(')) return null
    const bc = stripTrailingSeps(ac.rest.slice(0, cm.index))
    let b = bc.rest,
      hadParen = false,
      hadCast = false
    while (b.endsWith(')')) {
      b = b.slice(0, -1)
      hadParen = true
    }
    const castMatch = SQL_BREAKOUT_CAST_SUFFIX_RE.exec(b)
    if (castMatch) {
      b = b.slice(0, castMatch.index)
      hadCast = true
    }
    if (b.endsWith("'") || b.endsWith('"')) {
      quote = b.slice(-1) as "'" | '"'
      b = b.slice(0, -1)
    }
    if (!b.length || (isWord ? !bc.stripped && !hadParen && (hadCast || !quote) : hadCast))
      return null
    if (allowCompound && parseBooleanPredicateCore(b, false, true)) return null
    base = b
    clause = raw.slice(b.length)
    pre = `${expr.slice(b.length, m.idx)}${m.pre}`
    lead = null
  }
  return {
    baseValue: base,
    predicateClause: clause,
    predicatePrefix: pre,
    skeleton: `${pre}${m.skel}${tail}`,
    quoteDelimiter: quote,
    combinator: comb,
    comparisonKind: m.kind,
    operator: m.op,
    arithmeticOp: m.arith,
    negated: m.neg,
    operands: m.ops,
    rawLength: raw.length,
    operandCharClass: charClassSig(m.ops.join('')),
    clauseCharClass: charClassSig(clause),
    leadingOperand: lead,
    truth: m.truth,
  }
}

export function parseBooleanPredicate(raw: string | null): ParsedBooleanPredicate | null {
  if (!raw || raw.length > MAX_PREDICATE_INPUT_LEN) return null
  const tryAt = (end: number) => parseBooleanPredicateCore(raw.slice(0, end), true, false, raw)
  const d = tryAt(raw.length)
  if (d) return d
  const bc = INLINE_CMT_RE.exec(raw)
  if (bc) {
    const p = tryAt(bc.index)
    if (p) return p
  }
  if (raw.endsWith('/*')) {
    const p = tryAt(raw.length - 2)
    if (p) return p
  }
  for (const mk of ['--', '#'] as const) {
    for (let i = 0, from = raw.length; i < 4; i += 1) {
      const idx = raw.lastIndexOf(mk, from - 1)
      if (idx < 0) break
      const p = tryAt(idx)
      if (p) return p
      from = idx
    }
  }
  return null
}

export function canonicalPredicateSkeleton(raw: string | null): CanonicalPredicateSkeleton | null {
  return parseBooleanPredicate(raw)
}
export function decodedText(value: string): string {
  try {
    return decodeURIComponent(value)
  } catch {
    return value
  }
}
export function stripBooleanPredicateSuffix(raw: string) {
  const p = canonicalPredicateSkeleton(raw)
  return p
    ? {
        baseValue: p.baseValue,
        predicateTruth: p.truth,
        predicateText: p.predicateClause,
        skeleton: p.skeleton,
      }
    : { baseValue: raw, predicateTruth: null, predicateText: null, skeleton: null }
}

export function verifyBooleanArmBaseParityCore(input: {
  controlValue: string
  variantValue: string
  baselineValue?: string
  hostPair?: HostMintedBooleanPairLike
}):
  | {
      ok: true
      sharedBase: string | null
      controlTruth: boolean | null
      variantTruth: boolean | null
    }
  | { ok: false; reason: string } {
  const { controlValue: cv, variantValue: vv, baselineValue: bv, hostPair: hp } = input
  const bad = (reason: string) => ({ ok: false as const, reason })
  const ok = (
    sharedBase: string | null,
    controlTruth: boolean | null,
    variantTruth: boolean | null,
  ) => ({ ok: true as const, sharedBase, controlTruth, variantTruth })
  if (hp) {
    if (!hp.baseValue.trim()) return bad('host-minted pair has empty base')
    const checked = verifyHostBooleanPairShape(hp)
    if (!checked.ok) return bad(checked.reason)
    if (bv !== undefined && bv !== hp.baseValue) return bad('baseline != host-minted base')
    const d = pairDir(hp, cv, vv)
    return d
      ? ok(hp.baseValue, d === 'true', d === 'false')
      : bad('arms do not match host-minted pair')
  }
  if (
    bv !== undefined &&
    (stripBooleanPredicateSuffix(bv).predicateTruth !== null ||
      STANDALONE_EMPTY_BASE_PRED_RE.test(bv))
  ) {
    return bad('baseline must be non-predicate')
  }
  const ctl = stripBooleanPredicateSuffix(cv),
    vr = stripBooleanPredicateSuffix(vv)
  if (
    (ctl.predicateTruth === null && STANDALONE_EMPTY_BASE_PRED_RE.test(cv)) ||
    (vr.predicateTruth === null && STANDALONE_EMPTY_BASE_PRED_RE.test(vv))
  ) {
    return bad('empty-base/standalone predicates forbidden')
  }
  if (ctl.predicateTruth !== null && vr.predicateTruth !== null) {
    if (ctl.predicateTruth === vr.predicateTruth)
      return bad('arms must carry opposite boolean predicates')
    if (ctl.baseValue !== vr.baseValue || (bv !== undefined && bv !== ctl.baseValue))
      return bad('mismatched boolean arm base values')
    if (ctl.skeleton !== vr.skeleton) return bad('arms must share canonical predicate skeleton')
    if (!hasEqualLengthAndCharMultiset(cv, vv))
      return bad('arms must have identical byte length and character multiset')
    return ok(ctl.baseValue, ctl.predicateTruth, vr.predicateTruth)
  }
  if (ctl.predicateTruth !== null || vr.predicateTruth !== null) {
    const p = ctl.predicateTruth !== null ? ctl : vr,
      benign = ctl.predicateTruth !== null ? vv : cv
    if (p.baseValue !== benign || (bv !== undefined && bv !== benign))
      return bad('predicate base != benign/baseline')
    return ok(benign, ctl.predicateTruth, vr.predicateTruth)
  }
  return ok(bv ?? null, null, null)
}

function bodySignature(arm: BooleanDifferentialArm, param?: string | null): Map<string, string> {
  const sig = new Map<string, string>()
  const leaf = (v: string) =>
    !v
      ? 'empty'
      : UUID_RE.test(v)
        ? 'uuid'
        : /^-?\d+$/.test(v)
          ? Number(v) === 0
            ? 'num:zero'
            : Number(v) === 1
              ? 'num:one'
              : Number(v) > 0
                ? 'num:many'
                : 'num:negative'
          : /^(?:true|false)$/i.test(v)
            ? `bool:${v.toLowerCase()}`
            : param && v.toLowerCase().includes(param.toLowerCase())
              ? 'predicate'
              : /^[A-Za-z0-9_+/=-]{16,}$/.test(v)
                ? 'token'
                : v.length <= 32
                  ? 'short'
                  : 'long'
  if (arm.json !== undefined) {
    const walk = (n: unknown, p: string, d: number): void => {
      if (d > 6 || sig.size >= 256) return
      const k = p || '$'
      if (n == null) {
        sig.set(k, 'null')
        return
      }
      if (Array.isArray(n)) {
        sig.set(
          `${k}[]`,
          !n.length ? 'len:0' : n.length === 1 ? 'len:1' : n.length <= 3 ? 'len:few' : 'len:many',
        )
        for (let i = 0; i < Math.min(n.length, 8); i += 1) walk(n[i], `${k}[${i}]`, d + 1)
        return
      }
      if (typeof n === 'object') {
        for (const [ck, v] of Object.entries(n as Record<string, unknown>).slice(0, 64))
          walk(v, p ? `${p}.${ck}` : ck, d + 1)
        return
      }
      sig.set(k, leaf(String(n)))
    }
    walk(arm.json, '', 0)
    if (!sig.size) sig.set('$', 'empty')
  } else {
    const t = String(arm.body ?? ''),
      ln = t.split('\n').length,
      tg = (t.match(/<\s*[A-Za-z][^>]*>/g) ?? []).length
    sig.set(
      'body.length',
      !t ? 'len:0' : t.length < 64 ? 'len:small' : t.length < 1024 ? 'len:medium' : 'len:large',
    )
    sig.set('body.lines', ln <= 1 ? 'len:1' : ln <= 8 ? 'len:few' : 'len:many')
    sig.set(
      'body.tags',
      !tg ? 'tags:0' : tg <= 2 ? 'tags:few' : tg <= 8 ? 'tags:many' : 'tags:lots',
    )
  }
  sig.set('$status', arm.status === null ? 'none' : `${Math.floor(arm.status / 100)}xx`)
  return sig
}

function findXmlTagRange(
  lo: string,
  tag: string,
  from = 0,
  selfClosing = false,
): readonly [number, number, number, boolean] | 'bad' | null {
  const op = `<${tag.toLowerCase()}`,
    cl = `</${tag.toLowerCase()}>`
  for (let pos = from; pos < lo.length;) {
    const st = lo.indexOf(op, pos)
    if (st < 0) return null
    const ch = lo[st + op.length]
    if (!ch || !'> \t\n\r/'.includes(ch)) {
      pos = st + op.length
      continue
    }
    const oe = lo.indexOf('>', st + op.length)
    if (oe < 0) return 'bad'
    if (lo[oe - 1] === '/') {
      if (selfClosing) return [oe + 1, oe + 1, oe + 1, true]
      pos = oe + 1
      continue
    }
    const cs = lo.indexOf(cl, oe + 1)
    return cs < 0 ? 'bad' : [oe + 1, cs, cs + cl.length, false]
  }
  return null
}

/** R3-05 C60: the one XML tag a param binds (`null` = none); value extraction and the shape mask both read it. */
function xmlTagOf(param: string): string | null {
  const tag = leafOf(param).trim().toLowerCase()
  return tag && XML_TAG_RE.test(tag) ? tag : null
}

function extractXmlTagValue(body: string, param: string): string | null | undefined {
  const tag = xmlTagOf(param)
  if (tag === null) return undefined
  const lo = asciiLower(body)
  if (lo.includes('<!')) return null
  let pos = 0,
    hit: string | undefined
  if (lo.startsWith('<?')) {
    const dc = lo.indexOf('?>', 5)
    if (
      !lo.startsWith('<?xml') ||
      !' \t\n\r?'.includes(lo[5] ?? '') ||
      dc < 0 ||
      lo.slice(2, dc).includes('<')
    )
      return null
    pos = dc + 2
  }
  if (lo.indexOf('<?', pos) >= 0) return null
  while (pos < lo.length) {
    const r = findXmlTagRange(lo, tag, pos, true)
    if (r === 'bad') return null
    if (!r) break
    if (hit !== undefined) return null
    if (r[3]) {
      hit = ''
      pos = r[2]
      continue
    }
    const rv = body.slice(r[0], r[1])
    if (rv.includes('<')) return null
    hit = rv
      .replace(/&lt;/gi, '<')
      .replace(/&gt;/gi, '>')
      .replace(/&quot;/gi, '"')
      .replace(/&apos;|&#0*39;|&#x0*27;/gi, "'")
      .replace(/&amp;/gi, '&')
    pos = r[2]
  }
  return hit
}

/**
 * FIX-QA-08B119959: `param`'s reading over every request plane (query, body, headers) through the shared decoded
 * request-plane view. A repeated key is `ambiguous_duplicate` and an unreadable plane `unreadable`, never `absent`.
 */
function extractBooleanParamReadings(
  arm: BooleanDifferentialArm,
  param: string,
): { readonly whatwg: DecodedKeyReading; readonly literal: DecodedKeyReading } {
  // R3-05 W10: an indexed JSON path binds ONLY its exact leaf (no last-segment key-name or form-key fallback).
  const segs = parseIndexedJsonPath(param),
    w = legacyLeafKey(param),
    readings: DecodedKeyReading[] = [],
    litReadings: DecodedKeyReading[] = []
  const u = parseUrl(arm.pathAndQuery)
  const qp = u && queryPairs(u),
    qlp = u && literalQueryPairs(u)
  if (u && (!qp || !qlp)) return { whatwg: UNREADABLE_KEY, literal: UNREADABLE_KEY }
  if (qp && qlp) {
    const sqErr = strippedQKeyError(u.search.slice(1), qp, qlp, [param])
    if (sqErr) return { whatwg: sqErr, literal: sqErr }
    readings.push(readDecodedKey(qp, param))
    litReadings.push(readDecodedKey(qlp, param))
  }
  const body = armBody(arm)
  if (body === UNREAD) return { whatwg: UNREADABLE_KEY, literal: UNREADABLE_KEY }
  if (body?.text) {
    const t = body.text
    if (t.length > BODY_CAP) return { whatwg: UNREADABLE_KEY, literal: UNREADABLE_KEY }
    const isForm = isFormUrlEncodedHeader(arm.requestHeaders)
    const isXmlOrJsonStart = t.startsWith('<') || t[0] === '{' || t[0] === '['
    if (t.startsWith('<')) {
      const xv = extractXmlTagValue(t, param)
      if (xv === null) return { whatwg: UNREADABLE_KEY, literal: UNREADABLE_KEY }
      if (xv !== undefined) {
        const xr = readingOfValues([xv])
        readings.push(xr)
        litReadings.push(xr)
      }
    } else if (t[0] === '{' || t[0] === '[') {
      const bh = body.json === undefined ? null : jsonParamHits(body.json, param, segs)
      if (!bh) return { whatwg: UNREADABLE_KEY, literal: UNREADABLE_KEY }
      const jr = readingOfValues(bh)
      readings.push(jr)
      litReadings.push(jr)
    }
    if (isForm || (!isXmlOrJsonStart && t.includes('='))) {
      const sp = formPairs(t),
        lp = literalFormPairs(t)
      if (!sp || !lp) return { whatwg: UNREADABLE_KEY, literal: UNREADABLE_KEY }
      const r = readDecodedKey(sp, param),
        useLeaf = r.kind === 'absent' && w !== param
      const sqErr = strippedQKeyError(t, sp, lp, useLeaf ? [param, w] : [param])
      if (sqErr) return { whatwg: sqErr, literal: sqErr }
      readings.push(useLeaf ? readDecodedKey(sp, w) : r)
      litReadings.push(readDecodedKey(lp, useLeaf ? w : param))
    }
  }
  const hs = Object.entries(arm.requestHeaders ?? {}),
    lw = param.toLowerCase()
  if (hs.some(([k, v]) => typeof v !== 'string' && k.toLowerCase() === lw))
    return { whatwg: UNREADABLE_KEY, literal: UNREADABLE_KEY }
  const hr = readDecodedKey(hs, param)
  readings.push(hr)
  litReadings.push(hr)
  return {
    whatwg: mergeDecodedReadings(readings),
    literal: mergeDecodedReadings(litReadings),
  }
}
function extractBooleanParamValue(arm: BooleanDifferentialArm, param: string): DecodedKeyReading {
  const { whatwg, literal } = extractBooleanParamReadings(arm, param)
  // R3-05: a key that is duplicated or unreadable under RFC 3986 (`+` literal, e.g. `a+b` beside `a%2Bb`) fails closed.
  if (literal.kind === 'unreadable' || literal.kind === 'ambiguous_duplicate') return literal
  return whatwg
}
const singleOf = (r: DecodedKeyReading): string | null => (r.kind === 'single' ? r.value : null)
const spacePlusMask = (decoded: string, literal: string): string => {
  let out = ''
  for (let i = 0; i < decoded.length; i += 1)
    if (decoded[i] === ' ') out += literal[i] === '+' ? '+' : ' '
  return out
}

function maskBody(
  rawBody: string,
  param: string,
  segs: readonly JsonPathSegment[] | null,
): string | null {
  const t = rawBody.trim(),
    w = legacyLeafKey(param)
  if (!t) return null
  // C60 n9: a body past the read ceiling is unreadable, never a twin (a prefix compare hides any later difference).
  if (t.length > BODY_CAP) return `oversize:${randomUUID()}`
  if (segs && (t[0] === '{' || t[0] === '[')) {
    // Unparsable or non-canonical raw JSON stays verbatim so any cross-arm difference fails the shape check (fail closed).
    return maskRawJsonLeaf(t, segs, INJ) ?? t
  }
  if (t.startsWith('<')) {
    // A tag extraction never binds stays verbatim, so any cross-arm difference fails the shape check (fail closed).
    const tag = xmlTagOf(param)
    if (tag === null) return t
    const lo = asciiLower(t)
    let out = '',
      cur = 0
    while (cur < t.length) {
      const r = findXmlTagRange(lo, tag, cur, false)
      if (!r || r === 'bad') {
        out += t.slice(cur)
        break
      }
      out += t.slice(cur, r[0]) + INJ + t.slice(r[1], r[2])
      cur = r[2]
    }
    return out
  }
  if (t.includes('=')) {
    const sp = formPairs(t)
    // A malformed escape never shapes as a twin (two spellings of one raw value would alias once re-encoded);
    // shape both `+` readings and any leading-`?`-stripped readings so `+`/`%20`/`%2B` and `?`/`%3F` never alias.
    if (!sp) return `malformed:${randomUUID()}`
    const has = (k: string) => sp.some(([x]) => x === k)
    const mask = has(param) ? param : w !== param && has(w) ? w : null
    return shapeUrlencodedPlane(t, mask)
  }
  return t
}

function requestShape(arm: BooleanDifferentialArm, param: string, segIdx?: number | null): string {
  const ex = param ? param.toLowerCase() : null,
    segs = parseIndexedJsonPath(param),
    // R3-05 C60: mask exactly the key extraction binds (a malformed bracket param never falls back to its last segment).
    w = legacyLeafKey(param)
  let authDigest = typeof arm.authDigest === 'string' ? arm.authDigest.trim().toLowerCase() : ''
  // R3-05 review (QA-B5CBADA71 n16): a case- / whitespace-variant duplicate name (auth and volatile ones included) lets
  // an exact-case or first-wins reader see a value the lower-cased pairs hide once the copies swap spelling: never a twin.
  const names = Object.keys(arm.requestHeaders ?? {}).map(k => k.trim().toLowerCase())
  if (new Set(names).size !== names.length) return `dup_header:${randomUUID()}`
  // QA-B5CBADA71 n16: every header line keeps its own pair in wire order (a case-variant duplicate name never folds
  // last-wins, so a header present on one arm only always shapes apart).
  const headers: (readonly [string, string])[] = [],
    authPairs: string[] = []
  for (const [k, v] of Object.entries(arm.requestHeaders ?? {})) {
    const lk = k.toLowerCase()
    if (!authDigest && AUTH_HDRS.has(lk) && (!ex || lk !== ex)) authPairs.push(`${lk}=${v}`)
    if (!BOOLEAN_VOLATILE_HEADERS.has(lk)) headers.push([lk, ex && lk === ex ? INJ : v])
  }
  if (!authDigest && authPairs.length)
    authDigest = createHash('sha256').update(authPairs.sort().join('\n')).digest('hex').slice(0, 16)
  let path = arm.pathAndQuery ?? ''
  const u = parseUrl(arm.pathAndQuery)
  if (u) {
    let pn = u.pathname
    if (segIdx != null && segIdx >= 0) {
      const s = pn.split('/')
      if (segIdx < s.length) {
        s[segIdx] = INJ
        pn = s.join('/')
      }
    }
    const qs = shapeUrlencodedPlane(u.search.slice(1), param || null)
    path = qs.startsWith('malformed:') ? qs : `${pn}?${qs}`
  }
  const maskJson = (n: unknown): unknown =>
    Array.isArray(n)
      ? n.map(maskJson)
      : !n || typeof n !== 'object'
        ? n
        : Object.fromEntries(
            Object.entries(n as Record<string, unknown>).map(([k, c]) => [
              k,
              k === param || k === w ? INJ : maskJson(c),
            ]),
          )
  const b = armBody(arm)
  // An unread body is never a twin; a canonically encoded JSON body shapes by its reading, any other text by maskBody.
  if (b === UNREAD) return `unread:${randomUUID()}`
  const json =
    b?.json !== undefined && b.text.length <= BODY_CAP && JSON.stringify(b.json) === b.text
  return JSON.stringify({
    origin: (arm.origin ?? '').trim().toLowerCase(),
    persona: (arm.persona ?? '').trim().toLowerCase(),
    authDigest,
    method: (arm.method ?? '').toUpperCase(),
    path,
    json: !json ? null : segs ? maskJsonLeaf(b.json, segs, INJ) : maskJson(b.json),
    // R3-05 C60: decoded JSON text is never form-split (an embedded `&param=` string masks every byte up to the next `&`).
    body:
      json || !b ? null : b.json !== undefined && !segs ? b.text : maskBody(b.text, param, segs),
    headers,
  })
}

function resolveTriangleValues(input: {
  baseline: BooleanDifferentialArm
  armA: BooleanDifferentialArm
  armB: BooleanDifferentialArm
  param?: string | null
  requireNamedParam?: boolean
}) {
  const arms = [input.baseline, input.armA, input.armB] as const
  let param = input.param?.trim() || ''
  if (!param && !input.requireNamedParam) {
    // FIX-QA-08B119959: a repeated key reads as every value it carries (never first-wins), so a differing duplicate
    // surfaces as a candidate and then fails closed as ambiguous instead of hiding behind its first value.
    const collect = (arm: BooleanDifferentialArm) => {
      const pairs: DecodedPair[] = []
      const u = parseUrl(arm.pathAndQuery)
      if (u) pairs.push(...(queryPairs(u) ?? []))
      const b = armBody(arm)
      if (b && b !== UNREAD && b.json && typeof b.json === 'object')
        for (const [p, v] of flattenJson(b.json)) pairs.push([leafOf(p), v])
      else if (b && b !== UNREAD && !b.text.startsWith('<') && b.text.includes('='))
        pairs.push(...(formPairs(b.text.slice(0, BODY_CAP)) ?? []))
      for (const [k, v] of Object.entries(arm.requestHeaders ?? {})) {
        const lk = k.toLowerCase()
        if (!BOOLEAN_VOLATILE_HEADERS.has(lk)) pairs.push([lk, v])
      }
      return new Map([...decodedKeyReadings(pairs)].map(([k, r]) => [k, JSON.stringify(r)]))
    }
    const [b, a, c] = arms.map(collect) as [
      Map<string, string>,
      Map<string, string>,
      Map<string, string>,
    ]
    const d = [...new Set([...b.keys(), ...a.keys(), ...c.keys()])].filter(k =>
      triDiff(b.get(k), a.get(k), c.get(k)),
    )
    if (d.length === 1) param = d[0]!
  }
  const named = param ? arms.map(x => extractBooleanParamValue(x, param)) : null
  let [bVal, vA, vB] = named ? named.map(singleOf) : [null, null, null]
  let segIdx: number | null = null
  // FIX-QA-08B119959: only a param absent from every arm may bind a path segment (a duplicated or unreadable one fails
  // closed; the shape mask folds every duplicate into one placeholder, hiding values that differ across arms).
  if (named ? named.every(r => r.kind === 'absent') : !input.requireNamedParam) {
    const urls = arms.map(x => parseUrl(x.pathAndQuery))
    if (urls.every(Boolean)) {
      const [bs, as, cs] = urls.map(u => u!.pathname.split('/')) as [string[], string[], string[]]
      const d =
        bs.length === as.length && bs.length === cs.length
          ? bs.map((_, i) => i).filter(i => triDiff(bs[i], as[i], cs[i]))
          : []
      if (d.length === 1) {
        const i = d[0]!
        segIdx = i
        bVal = decodedText(bs[i]!)
        vA = decodedText(as[i]!)
        vB = decodedText(cs[i]!)
        if (!param) param = `$path[${i}]`
      }
    }
  }
  return { param, bVal: bVal ?? null, vA: vA ?? null, vB: vB ?? null, segIdx }
}

export function verifyBooleanTriangleBinding(input: {
  baseline: BooleanDifferentialArm
  armA: BooleanDifferentialArm
  armB: BooleanDifferentialArm
  param?: string | null
  requireNamedParam?: boolean
  hostPair?: HostBooleanPairBinding | null
  allowUnequalLength?: boolean
}): BooleanTriangleBindingResult {
  const { baseline, armA, armB, hostPair, allowUnequalLength } = input
  const { param, bVal, vA, vB, segIdx } = resolveTriangleValues(input)
  const fail = (
    code: BooleanTriangleBindingResult['code'],
    reason: string,
  ): BooleanTriangleBindingResult => ({
    ok: false,
    param: param || null,
    baseValue: null,
    trueArm: null,
    code,
    reason,
    pathSegmentIndex: segIdx,
    skeleton: null,
  })
  if (!param) return fail('param', 'Must name the injected parameter.')
  const baseShape = requestShape(baseline, param, segIdx)
  if (
    baseShape !== requestShape(armA, param, segIdx) ||
    baseShape !== requestShape(armB, param, segIdx)
  ) {
    return fail(
      'shape',
      'Arms differ beyond injected parameter (origin, persona, auth, or request shape).',
    )
  }
  if (bVal === null || vA === null || vB === null || !bVal.trim())
    return fail('base_binding', `Non-empty "${param}" required uniquely in all 3 arms.`)
  // R3-05: the injected value's own `+` vs `%20` space encoding must match across baseline / true / false arms so an
  // RFC 3986 server (`+` literal) never sees `+` on one arm and `%20` on the other.
  if (segIdx === null) {
    const literalOf = (a: typeof baseline) =>
      singleOf(extractBooleanParamReadings(a, param).literal)
    const bLit = literalOf(baseline)
    const litA = literalOf(armA)
    const litB = literalOf(armB)
    if (bLit !== null && litA !== null && litB !== null) {
      const basePrefixMismatch =
        vA.startsWith(bVal) &&
        vB.startsWith(bVal) &&
        (!litA.startsWith(bLit) || !litB.startsWith(bLit))
      const armPlusMismatch = spacePlusMask(vA, litA) !== spacePlusMask(vB, litB)
      if (basePrefixMismatch || armPlusMismatch)
        return fail('shape', `Asymmetric "+" vs "%20" space encoding on "${param}" across arms.`)
    }
  }
  if (canonicalPredicateSkeleton(bVal) || parseBooleanPredicateCore(bVal, true, true, bVal))
    return fail('predicate', 'Baseline must be non-predicate.')
  if (booleanBaseClauseRejection(bVal))
    return fail('base_binding', 'Baseline must be a scalar literal, not a query clause.')
  if (hostPair && (bVal !== hostPair.baseValue || !pairDir(hostPair, vA, vB)))
    return fail('base_binding', `"${param}" != host-minted boolean pair.`)
  if (hostPair) {
    const checked = verifyHostBooleanPairShape(hostPair)
    if (!checked.ok) return fail('predicate', checked.reason)
    return {
      ok: true,
      param,
      baseValue: bVal,
      trueArm: vA === hostPair.trueValue ? 'armA' : 'armB',
      code: 'ok',
      reason: '',
      pathSegmentIndex: segIdx,
      skeleton: hostPair.sqlBreakout ? 'host-minted-sql-breakout' : 'host-minted-boolean-pair',
      trueArmLength: hostPair.trueValue.length,
      falseArmLength: hostPair.falseValue.length,
      trueArmValue: hostPair.trueValue,
      falseArmValue: hostPair.falseValue,
    }
  }
  const pA = canonicalPredicateSkeleton(vA),
    pB = canonicalPredicateSkeleton(vB)
  if (!pA || !pB || pA.truth === pB.truth)
    return fail(
      'predicate',
      'Arms must carry opposite, explicit non-empty-base boolean predicate expressions.',
    )
  const tP = pA.truth ? pA : pB,
    fP = pA.truth ? pB : pA
  if (
    !tP.baseValue ||
    !fP.baseValue ||
    tP.baseValue !== fP.baseValue ||
    tP.baseValue !== bVal ||
    tP.quoteDelimiter !== fP.quoteDelimiter
  ) {
    return fail('base_binding', `Base value or quote delimiter mismatch on "${param}".`)
  }
  if (
    tP.predicatePrefix !== fP.predicatePrefix ||
    tP.skeleton !== fP.skeleton ||
    tP.clauseCharClass !== fP.clauseCharClass ||
    tP.operandCharClass !== fP.operandCharClass
  ) {
    return fail('skeleton', `Skeleton or character-class mismatch on "${param}".`)
  }
  if (!allowUnequalLength) {
    const lensOk =
      tP.operands.length === fP.operands.length &&
      tP.operands.every((op, i) => op.length === fP.operands[i]!.length)
    if (tP.rawLength !== fP.rawLength || !lensOk)
      return fail('skeleton', `Unequal lengths on "${param}" (${tP.rawLength} vs ${fP.rawLength}).`)
  }
  return {
    ok: true,
    param,
    baseValue: bVal,
    trueArm: pA.truth ? 'armA' : 'armB',
    code: 'ok',
    reason: '',
    pathSegmentIndex: segIdx,
    skeleton: tP.skeleton,
    trueArmLength: tP.rawLength,
    falseArmLength: fP.rawLength,
    trueArmValue: pA.truth ? vA : vB,
    falseArmValue: pA.truth ? vB : vA,
  }
}

export function verifyStampedBooleanPairRound<
  E extends ReceiptTranscriptEntry,
  S extends HostStampedBooleanPairBase,
  C extends HostMintedBooleanPairChallengeBase,
>(
  input: StampedBooleanPairRoundInput<E, S, C>,
): { ok: true; challenge: C } | { ok: false; reason: string } {
  const {
    baseline,
    armA,
    armB,
    param,
    requireBaseline,
    requireArmATrue,
    oracle,
    stampOf,
    targetOrigin,
    runId,
    extractParam,
    normalizeOrigin,
    exactPathnameOf,
  } = input
  const bad = (reason: string) => ({ ok: false as const, reason })
  if (!runId) return bad('hostBooleanPair requires a host runId.')
  const sA = stampOf(armA),
    sB = stampOf(armB)
  if (!sA || !sB) return bad('missing host-minted hostBooleanPair stamp.')
  const ver = (e: E, stamp: S, armRole: BooleanPairArm) =>
    oracle.verifyBooleanPair(stamp, {
      runId,
      origin: e.origin ? normalizeOrigin(e.origin) : targetOrigin,
      method: e.step.method,
      route: exactPathnameOf(e.step.pathAndQuery ?? e.step.route ?? '/'),
      param,
      armRole,
      exchangeId: e.exchangeId,
    })
  const vA = ver(armA, sA, sA.arm),
    vB = ver(armB, sB, sB.arm)
  if (!vA || !vB) return bad('hostBooleanPair stamp failed verification.')
  if (vA.challengeId !== vB.challengeId || (vA.param && vA.param !== param))
    return bad('hostBooleanPair challengeId/param mismatch.')
  const aT = sA.arm === 'true' && sB.arm === 'false',
    aF = sA.arm === 'false' && sB.arm === 'true'
  if (requireArmATrue ? !aT : !aT && !aF)
    return bad(`need opposing hostBooleanPair true/false stamps (${sA.arm}/${sB.arm}).`)
  const arms: [E, S][] = [
    [armA, sA],
    [armB, sB],
  ]
  if (requireBaseline || baseline) {
    const sB0 = baseline ? stampOf(baseline) : undefined
    if (!baseline || !sB0) return bad('baseline missing hostBooleanPair stamp.')
    const vB0 = ver(baseline, sB0, 'baseline')
    if (!vB0 || vB0.challengeId !== vA.challengeId || sB0.arm !== 'baseline')
      return bad('baseline hostBooleanPair stamp mismatch.')
    arms.unshift([baseline, sB0])
  }
  for (const [e, stamp] of arms)
    if (extractParam(e, param) !== stamp.mintedValue)
      return bad(`"${e.exchangeId}" != hostBooleanPair value.`)
  return { ok: true, challenge: vA }
}

/** C-7: a cited host pair challenge must cite EVERY host-recorded round (no cherry-picked subset); returns the first omitted id. */
export function uncitedBooleanPairRound<E extends ReceiptTranscriptEntry>(
  entries: readonly E[],
  cited: readonly string[],
  stampOf: (entry: E) => HostStampedBooleanPairBase | undefined,
): string | null {
  const ids = new Set(cited),
    pairs = new Set(entries.filter(e => ids.has(e.exchangeId)).map(e => stampOf(e)?.challengeId))
  return (
    entries.find(e => {
      const stamp = stampOf(e)
      return stamp && pairs.has(stamp.challengeId) && !ids.has(e.exchangeId)
    })?.exchangeId ?? null
  )
}

const sigKey = (s: Map<string, string>) =>
  [...s.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([k, v]) => `${k}=${v}`)
    .join('|')

export function assessBooleanDifferential(input: {
  rounds: readonly BooleanDifferentialRound[]
  param?: string | null
  baseline?: BooleanDifferentialArm
  hostPair?: HostBooleanPairBinding | null
}): BooleanDifferentialAssessment {
  const { rounds, hostPair } = input,
    param = input.param?.trim() || ''
  const ev: BooleanDifferentialAssessment['evidence'] = {
    rounds: rounds.length,
    stable: false,
    controlStable: false,
    probeStable: false,
    requestShapeMismatch: false,
    serverErrors: false,
    echoedOnly: false,
    predicateContrast: false,
    changedPaths: [],
    echoPaths: [],
    hasBaseline: false,
    baselineStable: false,
    trueMatchesBaseline: false,
    baseBindingMismatch: false,
    statusClassMismatch: false,
  }
  const reject = (reason: string): BooleanDifferentialAssessment => ({
    required: true,
    satisfied: false,
    reason,
    evidence: ev,
  })
  if (!param) return reject('Must name the injected parameter.')
  if (rounds.length < 2)
    return reject('Needs at least two paired baseline/true/false triangle rounds.')

  const sCls = (s: number | null) => (s === null ? null : Math.floor(s / 100))
  const rawMap = (a: BooleanDifferentialArm) =>
    a.json !== undefined ? flattenJson(a.json) : new Map([['body.text', String(a.body ?? '')]])
  const bSigs: string[] = [],
    tSigs: string[] = [],
    fSigs: string[] = [],
    cSigs: string[] = [],
    pSigs: string[] = []
  const diffs: Array<{ changed: string[]; echoed: string[] }> = []
  const exact: BooleanExactnessRound[] = []
  for (const r of rounds) {
    const base = r.baseline ?? input.baseline
    if (!base)
      return reject(
        'Requires a full baseline / true-variant / false-variant triangle in every round.',
      )
    if ([base, r.control, r.probe].some(a => armServerFaultOrUntyped(a.status))) {
      ev.serverErrors = true
      return reject('Arm returned a server error (5xx).')
    }
    const bind = verifyBooleanTriangleBinding({
      baseline: base,
      armA: r.control,
      armB: r.probe,
      param,
      requireNamedParam: true,
      hostPair: r.hostPair ?? hostPair ?? null,
    })
    if (!bind.ok) {
      if (bind.code === 'shape') ev.requestShapeMismatch = true
      if (bind.code === 'base_binding') ev.baseBindingMismatch = true
      return reject(bind.reason)
    }
    const tArm = bind.trueArm === 'armA' ? r.control : r.probe,
      fArm = bind.trueArm === 'armA' ? r.probe : r.control
    const bCls = sCls(base.status)
    if (bCls === null || sCls(tArm.status) !== bCls || sCls(fArm.status) !== bCls) {
      ev.statusClassMismatch = true
      return reject(
        `Status class mismatch (${base.status ?? 'none'} vs ${tArm.status ?? 'none'}/${fArm.status ?? 'none'}).`,
      )
    }
    const tMap = bodySignature(tArm, param),
      fMap = bodySignature(fArm, param),
      tS = sigKey(tMap),
      fS = sigKey(fMap)
    bSigs.push(sigKey(bodySignature(base, param)))
    tSigs.push(tS)
    fSigs.push(fS)
    cSigs.push(bind.trueArm === 'armA' ? tS : fS)
    pSigs.push(bind.trueArm === 'armA' ? fS : tS)
    const cRaw = rawMap(tArm),
      pRaw = rawMap(fArm)
    const boundVal = (arm: BooleanDifferentialArm) =>
      bind.pathSegmentIndex !== null
        ? decodedText(parseUrl(arm.pathAndQuery)?.pathname.split('/')[bind.pathSegmentIndex] ?? '')
        : (singleOf(extractBooleanParamValue(arm, param)) ?? '')
    const inj = [boundVal(fArm), boundVal(tArm)].filter(Boolean)
    const changed: string[] = [],
      echoed: string[] = []
    for (const p of new Set([...cRaw.keys(), ...pRaw.keys(), ...tMap.keys(), ...fMap.keys()])) {
      if ((tMap.get(p) ?? '') === (fMap.get(p) ?? '')) continue
      changed.push(p)
      if (
        isBooleanDifferentialEchoOnly(cRaw.get(p) ?? '', pRaw.get(p) ?? '', leafOf(p), param, inj)
      )
        echoed.push(p)
    }
    diffs.push({ changed, echoed })
    exact.push({
      baseline: base,
      trueArm: tArm,
      falseArm: fArm,
      injected: inj,
      baseValue: bind.baseValue ?? '',
    })
  }
  ev.hasBaseline = true
  ev.predicateContrast = true
  ev.baselineStable = allEq(bSigs)
  ev.controlStable = allEq(cSigs)
  ev.probeStable = allEq(pSigs)
  if (!ev.baselineStable || !ev.controlStable || !ev.probeStable)
    return reject('Response structure unstable across rounds.')
  ev.trueMatchesBaseline = tSigs.every((s, i) => s === bSigs[i])
  if (!ev.trueMatchesBaseline)
    return reject('True-predicate variant did not match benign baseline structure.')

  const echoOnlyReason =
    'The only difference was the injected predicate echoed back (or a rotating nonce); no structural response change.'
  const struct = diffs.map(d =>
    d.echoed.length === d.changed.length
      ? ''
      : d.changed
          .filter(p => !d.echoed.includes(p))
          .sort()
          .join(','),
  )
  ev.echoPaths = [...new Set(diffs.flatMap(d => d.echoed))]
  ev.changedPaths = [...new Set(struct.flatMap(v => (v ? v.split(',') : [])))]
  if (diffs.every(d => d.changed.length > 0 && d.echoed.length === d.changed.length)) {
    ev.echoedOnly = true
    return reject(echoOnlyReason)
  }
  if (struct.some(v => !v)) return reject('Round showed no structural response change.')
  if (!allEq(struct) || !allEq(fSigs))
    return reject('Structural response difference unstable across rounds.')
  // C71-W2-M3: a false arm equal to its baseline modulo measured drift and echo is no divergence (bucket cliffs).
  if (booleanDivergenceIsDriftOrEcho(exact)) {
    ev.echoedOnly = true
    return reject(echoOnlyReason)
  }
  ev.stable = true
  return {
    required: true,
    satisfied: true,
    evidence: ev,
    reason: `Full baseline/true/false triangle across ${rounds.length} rounds (diverged in ${ev.changedPaths.slice(0, 6).join(', ')}).`,
  }
}

/**
 * C84-W2: a triangle arm that cannot stand as a boolean reading: a `5xx` (`error`) or a present status the fold cannot
 * type (`ambiguous`/`unknown`: past `599`, fractional, non-finite, below `100`). Fail closed: an unread status rejects.
 */
function armServerFaultOrUntyped(status: number | null | undefined): boolean {
  const o = foldStatus(status)
  return o.kind === 'error' || (o.kind === 'ambiguous' && o.band === 'unknown' && status != null)
}
/** One benign / tautology / contradiction status round of the injection `statusBoolean` evidence (Oracle Shape #7). */
interface StatusBooleanTriangle {
  benign: ImpactStep
  tautology: ImpactStep
  contradiction: ImpactStep
}
/** Status-boolean evidence: the primary round plus its optional re-instantiated second round. */
interface StatusBooleanEvidence extends StatusBooleanTriangle {
  param?: string | null
  swappedRound?:
    | (StatusBooleanTriangle & { param?: string | null; hostPair?: HostBooleanPairBinding | null })
    | null
  hostPair?: HostBooleanPairBinding | null
}
/**
 * Oracle Shape #7: the status contrast of a benign / tautology / contradiction triangle. `lookup_denial` is the
 * R4-C-1 403/404 shape; `server_error` (application 500 contradiction) and `redirect_tautology` (PRG 302/303 tautology vs. the
 * benign arm's own non-redirect 2xx/401/403 outcome) never stand on one round (see `assessStatusBooleanContrast`).
 */
type StatusContrast = 'lookup_denial' | 'server_error' | 'redirect_tautology'

function statusContrastOf(t: StatusBooleanTriangle): StatusContrast | null {
  const { benign, tautology, contradiction } = t
  const denial = foldStatus(contradiction.status)
  if (isHttp2xx(benign.status) && isHttp2xx(tautology.status)) {
    // R4-C-1: never validation/auth/rate-limit 4xx; a 5xx is a server error, not a validator refusal.
    if (denial.kind === 'forbidden' || (denial.kind === 'not_found' && !denial.gone))
      return 'lookup_denial'
    // R3-05 review: only an application `500` where the tautology reproduces the benign status. A gateway/load-shed
    // 502/503/504 is positional, and a diverging tautology 2xx (e.g. 200 baseline vs 204 tautology) did not reproduce it.
    return denial.kind === 'error' && denial.status === 500 && benign.status === tautology.status
      ? 'server_error'
      : null
  }
  // R3-05 review: single trimmed `Location` key with no comma-folded / whitespace-smuggled URL (reuse `typed-outcome`).
  const redirectEx = {
    status: tautology.status,
    origin: tautology.origin ?? null,
    method: tautology.method,
    pathAndQuery: tautology.pathAndQuery ?? tautology.route ?? null,
    responseHeaders: tautology.responseHeaders ?? null,
  }
  const redirect =
    exchangeIsPostRedirectGet(redirectEx) && exchangeNamesCreatedLocation(redirectEx) !== null
  return redirect &&
    benign.status === contradiction.status &&
    (outcomeIsOk(denial) || outcomeIsAuthDenial(denial))
    ? 'redirect_tautology'
    : null
}

/**
 * Oracle Shape #7: a `server_error` / `redirect_tautology` contrast confirms only against a second, distinct round that
 * re-instantiates both predicates (`swappedRound`); `lookup_denial` stands on one round. The `status_differential`
 * receipt admits such rounds and pairs each with a sibling round through this one predicate.
 */
export function statusContrastNeedsSecondRound(t: StatusBooleanTriangle): boolean {
  const contrast = statusContrastOf(t)
  return contrast !== null && contrast !== 'lookup_denial'
}

/** A step's request header pairs (trimmed lowercase names); `null` when a case- or whitespace-variant duplicate name
 * erased its wire order (last-wins / joined values) or a pair is malformed: fail closed. */
function headerPlane(step: ImpactStep): (readonly [string, unknown])[] | null {
  const kv = Object.entries(step.requestHeaders ?? {}).map(
    ([k, v]) => [k.trim().toLowerCase(), v] as const,
  )
  if (kv.some(([k, v]) => !k || typeof v !== 'string')) return null
  return new Set(kv.map(([k]) => k)).size === kv.length ? kv : null
}

/**
 * R3-05 review (pmr-5e9d59a51bc7): a Shape #7 round binds its WHOLE request header plane (minus the injected header)
 * plus origin and actor metadata; one differing on a single arm can crash a clean twin.
 */
function samePlane(
  rounds: readonly StatusBooleanTriangle[],
  param: string | null | undefined,
): boolean {
  const own = param?.trim().toLowerCase()
  const plane = (step: ImpactStep) => {
    const kv = headerPlane(step)
    if (kv === null) return null
    return JSON.stringify([
      (step.origin ?? '').trim().toLowerCase(),
      step.actor.role ?? null,
      step.actor.tenant ?? null,
      step.actor.auth,
      kv.filter(([k]) => k !== own).sort(([a], [b]) => (a < b ? -1 : 1)),
    ])
  }
  return rounds.every(t => {
    const [first, ...rest] = [t.benign, t.tautology, t.contradiction].map(plane)
    return first != null && rest.every(p => p === first)
  })
}

/**
 * Status-only boolean exception. The 403/404 `lookup_denial` shape keeps its R4-C-1 rules (second round optional).
 * Oracle Shape #7 widens the contrast to an application 500 contradiction or a 302/303 redirect tautology ONLY with a second
 * round that (a) re-instantiates BOTH predicates with different values on the same skeleton/base (swapped or
 * equal lengths), (b) reproduces the identical benign / tautology / contradiction statuses, and (c) keeps the
 * same contrast kind. A transient crash, a malformed-input 500, or a length/charset validator cannot satisfy (a)-(c).
 */
export function assessStatusBooleanContrast(
  sb: StatusBooleanEvidence,
  injectionParam: string | null,
  injectionPair: HostBooleanPairBinding | null,
  routesAgree: boolean,
): { ok: true; contrast: StatusContrast; reason: string } | { ok: false } {
  const { benign, tautology, contradiction, swappedRound } = sb
  const contrast = statusContrastOf(sb)
  if (!contrast || (statusContrastNeedsSecondRound(sb) && !swappedRound)) return { ok: false }
  const primaryPair = sb.hostPair ?? injectionPair
  // R4-C-1 / R3-C-4: same skeleton/length/charset/base rules as `assessBooleanDifferential` (+ host pair parity).
  const binding = verifyBooleanTriangleBinding({
    baseline: stepToBooleanArm(benign),
    armA: stepToBooleanArm(tautology),
    armB: stepToBooleanArm(contradiction),
    param: sb.param ?? injectionParam,
    requireNamedParam: false,
    hostPair: primaryPair,
    allowUnequalLength: Boolean(swappedRound),
  })
  if (!routesAgree || !binding.ok || binding.trueArm !== 'armA') return { ok: false }
  if (swappedRound) {
    if (primaryPair && !swappedRound.hostPair) return { ok: false }
    if (statusContrastOf(swappedRound) !== contrast) return { ok: false }
    if (swappedRound.contradiction.status !== contradiction.status) return { ok: false }
    const sBinding = verifyBooleanTriangleBinding({
      baseline: stepToBooleanArm(swappedRound.benign),
      armA: stepToBooleanArm(swappedRound.tautology),
      armB: stepToBooleanArm(swappedRound.contradiction),
      param: swappedRound.param ?? sb.param ?? injectionParam,
      requireNamedParam: false,
      hostPair: primaryPair ? (swappedRound.hostPair ?? null) : null,
      allowUnequalLength: true,
    })
    const pTrueLen = binding.trueArmLength ?? 0
    const pFalseLen = binding.falseArmLength ?? 0
    const sTrueLen = sBinding.trueArmLength ?? 0
    const sFalseLen = sBinding.falseArmLength ?? 0
    const lengthsSymmetric =
      (pTrueLen === pFalseLen && sTrueLen === sFalseLen) ||
      (pTrueLen < pFalseLen && sTrueLen > sFalseLen) ||
      (pTrueLen > pFalseLen && sTrueLen < sFalseLen)
    const sameEndpoint =
      sameEntryOperation(
        { origin: benign.origin, step: benign },
        { origin: swappedRound.benign.origin, step: swappedRound.benign },
      ) &&
      normalizedReadTarget(benign).split('?', 1)[0] ===
        normalizedReadTarget(swappedRound.benign).split('?', 1)[0]
    const sameSkeleton =
      sBinding.skeleton === binding.skeleton &&
      (!primaryPair ||
        ((swappedRound.hostPair?.style ?? 'numeric') === (primaryPair.style ?? 'numeric') &&
          JSON.stringify(swappedRound.hostPair?.sqlBreakout ?? null) ===
            JSON.stringify(primaryPair.sqlBreakout ?? null)))
    if (
      !sBinding.ok ||
      sBinding.trueArm !== 'armA' ||
      sBinding.param !== binding.param ||
      sBinding.baseValue !== binding.baseValue ||
      !lengthsSymmetric ||
      !sameEndpoint ||
      !sameSkeleton
    )
      return { ok: false }
    // Shape #7: identical statuses on a second, distinct instantiation of both predicates (never a re-cited round).
    const reinstantiated =
      sBinding.trueArmValue !== undefined &&
      sBinding.falseArmValue !== undefined &&
      binding.trueArmValue !== undefined &&
      binding.falseArmValue !== undefined &&
      sBinding.trueArmValue !== binding.trueArmValue &&
      sBinding.falseArmValue !== binding.falseArmValue
    const identicalStatuses =
      swappedRound.benign.status === benign.status &&
      swappedRound.tautology.status === tautology.status
    if (contrast !== 'lookup_denial' && (!reinstantiated || !identicalStatuses))
      return { ok: false }
  }
  // QA-B5CBADA71 n16: `lookup_denial` binds no whole header plane, yet a duplicate name still hides a one-arm header.
  const rounds = swappedRound ? [sb, swappedRound] : [sb]
  if (
    contrast === 'lookup_denial'
      ? !rounds.every(t => [t.benign, t.tautology, t.contradiction].every(s => headerPlane(s)))
      : !samePlane(rounds, binding.param)
  )
    return { ok: false }
  const shape =
    contrast === 'lookup_denial'
      ? 'the benign baseline and tautology arm are 2xx while the contradiction arm fails'
      : contrast === 'server_error'
        ? 'across two re-instantiated predicate rounds the benign baseline and tautology arm stay 2xx while the contradiction arm returns the identical application 500'
        : 'across two re-instantiated predicate rounds the tautology arm is a same-origin 302/303 redirect while the contradiction arm reproduces the benign non-redirect outcome'
  return {
    ok: true,
    contrast,
    reason: `Status-only boolean exception (${contrast}): ${shape} (${benign.status}/${tautology.status}/${contradiction.status}) on the same request shape, canonical predicate skeleton, charset, and base value for "${binding.param}"; this is a paired predicate contrast, not a validator or malformed request.`,
  }
}
