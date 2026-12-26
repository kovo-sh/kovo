/**
 * Host-minted boolean predicate pairs: building a pair, checking its shape, and checking that all three arms send the same
 * base value. Pure parsing and arithmetic; it never judges a response.
 */
import type { NonceStamp } from '../../core/receipts/receipt-records.ts'
import type {
  BooleanPairStyle,
  SqlBooleanBreakout,
  HostMintedBooleanPairChallengeBase,
  HostStampedBooleanPairBase,
} from '../ir/proof-receipt-types.ts'
import { createHmac, randomInt, randomUUID } from 'node:crypto'

export interface NormalizedSqlBooleanBreakout {
  readonly closeParens: string
  readonly castType: string
  readonly commentTail: string
  readonly framing: string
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
export interface HostMintedBooleanPairLike {
  readonly baseValue: string
  readonly trueValue: string
  readonly falseValue: string
  readonly style?: BooleanPairStyle
  readonly sqlBreakout?: SqlBooleanBreakout
}
const MAX_PREDICATE_INPUT_LEN = 4096
const NUM_PRED_RE =
  // @syntactic-regex: lexer SQL-92 §8.2 comparison predicate
  /(\bNOT\s+)?(\(\s*)?(\d{1,12})(\s*)(==|=|!=|<>)(\s*)(\d{1,12})(?:(\s*)([+-])(\s*)(\d{1,12}))?\s*$/i
const STR_PRED_RE =
  // @syntactic-regex: lexer SQL-92 §8.2 comparison predicate
  /(\bNOT\s+)?(\(\s*)?(['"])([^'"]{0,64})\3(\s*)(==|=|!=|<>)(\s*)(['"])([^'"]{0,64})\8\s*$/i
const UNCLOSED_STR_RE =
  // @syntactic-regex: lexer SQL-92 §8.2 comparison predicate
  /(\bNOT\s+)?(\(\s*)?(['"])([^'"]{0,64})\3(\s*)(==|=|!=|<>)(\s*)\3([^'"]{0,64})$/i
// @syntactic-regex: lexer SQL-92 §5.2 token
const LIT_PRED_RE = /(\bNOT\s+)?(\(\s*)?(TRUE|FALSE)\s*$/i
// @syntactic-regex: lexer SQL-92 §5.2 token
const INLINE_CMT_RE = /\/\*[^*]{0,128}\*\/\s*$/
// @syntactic-regex: lexer SQL-92 §5.2 token
const SQL_BREAKOUT_CLOSE_PARENS_RE = /^\)*$/
// @syntactic-regex: lexer SQL-92 §5.2 token
const SQL_BREAKOUT_CAST_TYPE_RE = /^[A-Za-z_][A-Za-z_0-9]*(?:\.[A-Za-z_][A-Za-z_0-9]*)*$/
// @syntactic-regex: lexer SQL-92 §5.2 token
const SQL_BREAKOUT_CAST_SUFFIX_RE = /::[A-Za-z_][A-Za-z_0-9]*(?:\.[A-Za-z_][A-Za-z_0-9]*)*$/
// @syntactic-regex: lexer SQL-92 §5.2 token
const SQL_BREAKOUT_COMMENT_TAIL_RE = /^(?:|-- ?|#|\/\*)$/
// @syntactic-regex: lexer `buildBooleanPairChallengeBase` four-digit minted operand
const HOST_PAIR_OPERAND_RE = /^[1-9][0-9]{3}$/
const styleQuote = (style: BooleanPairStyle): '' | "'" | '"' =>
  style === 'numeric' ? '' : style === 'single_quote' ? "'" : '"'
const STANDALONE_EMPTY_BASE_PRED_RE =
  // @syntactic-regex: lexer SQL-92 §8.2 comparison predicate
  /^\s*(?:['")]*\s*(?:AND|OR|&&|\|\|)\s*)?(?:NOT\s+)?\(?\s*(?:\d+\s*(?:==|=|!=|<>)\s*\d+(?:\s*[+-]\s*\d+)?|['"][^'"]*['"]\s*(?:==|=|!=|<>)\s*['"][^'"]*['"]?|(?:TRUE|FALSE))\s*\)?\s*(?:--[^\r\n]*|#[^\r\n]*|\/\*[\s\S]*?\*\/)?\s*$/i
// @syntactic-regex: lexer SQL-92 §5.2 separator
const trimR = (s: string) => s.replace(/[ \t\r\n]+$/, '')
export const pairDir = (hp: HostMintedBooleanPairLike, a: string, b: string) =>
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
  const quote = styleQuote(style)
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
  const q = styleQuote(style)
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

export function parseBooleanPredicateCore(
  text: string,
  allowCompound: boolean,
  allowStandalone = false,
  fullRaw?: string,
): ParsedBooleanPredicate | null {
  if (!text || text.length > MAX_PREDICATE_INPUT_LEN) return null
  // @syntactic-regex: lexer SQL-92 §5.2 token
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
      // @syntactic-regex: lexer SQL-92 §8.12 boolean operator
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

export interface HostMintedBooleanPairChallenge extends HostMintedBooleanPairChallengeBase {
  readonly nonceStamp?: NonceStamp
}

/**
 * R4-C-1: Per-exchange host-stamped boolean-pair binding.
 * Stamped by the host on baseline/true/false exchanges at send time so `verifyReceipt()`
 * enforces host-minted equal-length, same-character-multiset predicate pairs and rejects
 * worker-chosen boolean triangles on both `boolean` and `status_differential` rules.
 */
export interface HostStampedBooleanPair extends HostStampedBooleanPairBase {
  readonly nonceStamp?: NonceStamp
}
