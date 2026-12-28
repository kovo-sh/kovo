/**
 * SQL Token-Containment, rule U4 (`layer: kernel` k2; pure, sync, zero-I/O): whether a client text on some request plane
 * carries the SQL that leads into the application's slot, so the slot's context may be the client's own (a console, a
 * filter DSL, a statement template) and never proves a breakout. `sql-containment.ts` holds the law itself.
 */
import { lexSqlTokens, type SqlDialect, type SqlToken } from '../../../core/text/sql-tokens.ts'

/** The SQL quote characters a host canary may place (`'` string literals; `"` MySQL string literals). */
export const isSqlQuote = (ch: string): boolean => ch === "'" || ch === '"'
export const unknownToken = (_x: never): false => false

/** A lexed text: its tokens with comments dropped, each compared by {@link sameToken}. */
export interface LexedText {
  readonly text: string
  readonly tokens: readonly SqlToken[]
}
export const withoutComments = (tokens: readonly SqlToken[]): readonly SqlToken[] =>
  tokens.filter(t => t.kind !== 'comment')
const tokenText = (text: string, t: SqlToken): string =>
  t.kind === 'word' ? t.text : text.slice(t.start, t.end)
/** Whether token `i` of `a` and token `k` of `b` are the same SQL token (words case-insensitively). */
function sameToken(a: LexedText, i: number, b: LexedText, k: number): boolean {
  const [x, y] = [a.tokens[i], b.tokens[k]]
  return (
    x !== undefined &&
    y !== undefined &&
    x.kind === y.kind &&
    tokenText(a.text, x) === tokenText(b.text, y)
  )
}

export function isScalarToken(kind: SqlToken['kind'] | undefined): boolean {
  switch (kind) {
    case 'numeric_literal':
    case 'string_literal':
    case 'bound_param':
    case 'word':
    case 'quoted_identifier':
    case 'ambiguous_double_quoted':
      return true
    case 'operator':
    case 'comment':
    case 'executable_comment_open':
    case undefined:
      return false
    default:
      return unknownToken(kind)
  }
}
/** Where a text may stop reading as plain SQL: a quote, a block comment, a dollar tag or a SQLite bracket. */
function isOpenerAt(text: string, k: number, dialect: SqlDialect): boolean {
  const ch = text.charAt(k)
  if (isSqlQuote(ch) || ch === '`' || (dialect === 'sqlite' && ch === '[')) return true
  return ch === '$' || (ch === '/' && text.charAt(k + 1) === '*')
}
/**
 * The readings of client text `t` that reach its own start or end: whole; up to its last opener when the whole is
 * unreadable (an apostrophe in a cookie); and after that opener.
 */
export function endReadings(t: string, dialect: SqlDialect): readonly LexedText[] {
  const lex = (text: string): readonly LexedText[] => {
    const r = lexSqlTokens(text, dialect)
    return r.kind === 'lexed' ? [{ text, tokens: withoutComments(r.tokens) }] : []
  }
  let cut = t.length - 1
  while (cut >= 0 && !isOpenerAt(t, cut, dialect)) cut -= 1
  const whole = lex(t)
  if (cut < 0) return whole
  const head = whole.length > 0 ? whole : lex(t.slice(0, cut))
  return [...head, ...lex(t.slice(cut + (t.charAt(cut) === '/' ? 2 : 1)))]
}
/** For each index of `t`, where SQL reads on past the whitespace and comments opening there (one right-to-left pass). */
export function gapEnds(t: string): Int32Array {
  const ends = new Int32Array(t.length + 1)
  ends[t.length] = t.length
  const closes: number[] = []
  let nearestClose = -1
  let lineEnd = t.length
  for (let i = t.length - 1; i >= 0; i--) {
    const ch = t.charAt(i)
    ends[i] = i
    if (ch === '\n' || ch === '\r') lineEnd = i
    if (ch <= ' ') ends[i] = ends[i + 1]!
    else if (t.startsWith('*/', i)) {
      nearestClose = i + 2
      closes.push(nearestClose)
    } else if (t.startsWith('/*', i)) {
      let close = closes.pop() ?? nearestClose
      if (close === i + 3) close = closes.pop() ?? -1 // the `*/` of `/*/` closes nothing
      if (close > i) ends[i] = ends[close]!
    } else if (ch === '#' || t.startsWith('--', i)) ends[i] = ends[lineEnd]!
  }
  return ends
}
/** A client text with its {@link gapEnds}. */
export interface ClientText {
  readonly text: string
  readonly gaps: Int32Array
}
/** Whether `ch` runs on in a word or number beside it (`$` opens a template variable, so it never does). */
const isRunChar = (ch: string): boolean =>
  (ch >= '0' && ch <= '9') ||
  (ch >= 'a' && ch <= 'z') ||
  (ch >= 'A' && ch <= 'Z') ||
  ch === '_' ||
  ch >= '\u0080'
/** The index past token `k` of `b` standing whole at `i` of `text`, else `-1`. */
function tokenEndAt(text: string, i: number, b: LexedText, k: number): number {
  const token = b.tokens[k]
  if (token === undefined) return -1
  const end = i + token.end - token.start
  const same =
    token.kind === 'word'
      ? text.slice(i, end).toLowerCase() === token.text
      : text.startsWith(b.text.slice(token.start, token.end), i)
  if (!same) return -1
  const runs = (ch: string): boolean =>
    isRunChar(ch) || (token.kind === 'numeric_literal' && ch === '.')
  if (runs(text.charAt(i)) && runs(text.charAt(i - 1))) return -1
  return runs(text.charAt(end - 1)) && runs(text.charAt(end)) ? -1 : end
}
/** Whether a token is a value, so a template variable may have put it there. */
function isValueToken(kind: SqlToken['kind'] | undefined): boolean {
  return kind === 'numeric_literal' || kind === 'string_literal' || kind === 'bound_param'
}
/**
 * The token pairs of `before` (each by its first index) that show whose SQL leads into the slot: the last two, the first
 * two and, when the token before the last is a scalar a template variable may have filled in (`"a" = 4 LIMIT`, sent as
 * `"a" = $x LIMIT $y`), the nearest pair before that scalar holding no value. A SQLite `"..."` may be that value or a name,
 * so the nearest pair under each reading counts.
 */
export function contextPairs(before: LexedText): readonly number[] {
  const { tokens } = before
  const last = tokens.length - 1
  if (last < 1) return []
  if (!isScalarToken(tokens[last - 1]?.kind)) return [last - 1, 0]
  const nearest = (doubleQuotedIsValue: boolean): number => {
    const holdsValue = (n: number): boolean =>
      isValueToken(tokens[n]?.kind) ||
      (doubleQuotedIsValue && tokens[n]?.kind === 'ambiguous_double_quoted')
    let k = last - 3
    while (k > 0 && (holdsValue(k) || holdsValue(k + 1))) k -= 1
    return k
  }
  return [last - 1, 0, ...new Set([nearest(false), nearest(true)])].filter((k, n) => n < 2 || k > 0)
}
/**
 * Whether client text `c` holds one of the {@link contextPairs} `pairs` of `before` side by side. Read from the raw text, never
 * from a lexed one: a statement template (`"a" = $x AND "b" = $y`) or a stray quote leaves a client text with no certain
 * SQL reading, and that must never pass for "no client context".
 */
export function carriesPair(c: ClientText, before: LexedText, pairs: readonly number[]): boolean {
  for (let i = 0; i < c.text.length; i++)
    for (const k of pairs) {
      const end = tokenEndAt(c.text, i, before, k)
      if (end >= 0 && tokenEndAt(c.text, c.gaps[end]!, before, k + 1) >= 0) return true
    }
  return false
}
/** Whether client reading `c` alone is the last operator of `before` (an operator field of a query builder). */
export function isLastOperator(c: LexedText, before: LexedText): boolean {
  const last = before.tokens.length - 1
  return (
    c.tokens.length === 1 &&
    before.tokens[last]?.kind === 'operator' &&
    sameToken(c, 0, before, last)
  )
}
