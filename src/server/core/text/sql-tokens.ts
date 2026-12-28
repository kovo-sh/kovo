/**
 * Lexical SQL tokens (core layer; Council 2 M2): the ONE SQL lexer behind the lab `db_wire_ast` skeleton
 * (`runtime/lab/lab-db-wire-ast.ts`) and literal-safe token-containment checks over a statement's text.
 *
 * Every token carries its half-open UTF-16 span `[start, end)` of the input; string literals and quoted identifiers also
 * carry their `body` span (inside the delimiters), so a reader can tell whether a value's bytes sit wholly inside one
 * literal body or cross a delimiter into executable text, from SQL lexical grammar alone (no keyword lists, no regexes).
 *
 * - Literals: `'...'` (a doubled quote stays inside), Postgres `E'...'` (backslash escapes; the prefix belongs to the
 *   literal), Postgres `$tag$...$tag$` dollar quoting, MySQL `"..."`.
 * - Identifiers: Postgres `"..."`, MySQL `` `...` ``; bare words are lower-cased.
 * - SQLite: `'...'` never reads a backslash as an escape; `[...]` and `` `...` `` are identifiers, `x'<hex>'` is a blob
 *   literal. `"..."` is its own `ambiguous_double_quoted` token: SQLite reads it as an identifier or, when no column has that
 *   name and the build allows it (DQS), as a string literal, and the text never shows which.
 * - Bound placeholders: MySQL and SQLite positional `?`, Postgres numbered `$n`, SQLite `?n`, `:name`, `@name`, `$name`.
 * - Comments: `--` (MySQL needs a following space or control char) and MySQL `#` run to the line end; `/* ... *\/` block
 *   comments (Postgres nests them). MySQL executes the body of `/*! ... *\/`, so its opener is its own token and the body
 *   lexes as statement text.
 * - Whitespace (every char `<= ' '`) yields no token; any other character is a one-char `operator` token.
 *
 * Fail closed: a text whose reading depends on server settings the text does not show (an odd backslash run before the
 * closing quote of a standard literal), an unterminated literal / identifier / comment, a malformed dollar tag or SQLite
 * blob, or a SQLite variable with a TCL suffix (`$a(b)`, `$a::b`: a build option) is
 * `unreadable`, never a best-effort partial token list. Pure and synchronous: no I/O, clock, or module-level state.
 */

export type SqlDialect = 'postgres' | 'mysql' | 'sqlite'

/** Half-open UTF-16 span `[start, end)` of the lexed text. */
export interface SqlSpan {
  readonly start: number
  readonly end: number
}

/** How a string literal is delimited (`escape_single`: Postgres `E'...'`, where backslashes escape). */
export type SqlLiteralDelimiter = 'single' | 'escape_single' | 'double' | 'dollar'

/** A bound placeholder: a positional `?` (each one its own parameter), a numbered `$n` / `?n`, or a SQLite named one. */
export type SqlPlaceholder =
  | { readonly kind: 'positional' }
  | { readonly kind: 'numbered' | 'named'; readonly text: string }

export type SqlToken =
  | (SqlSpan & {
      readonly kind: 'string_literal'
      readonly delimiter: SqlLiteralDelimiter
      readonly body: SqlSpan
    })
  | (SqlSpan & { readonly kind: 'numeric_literal' })
  | (SqlSpan & { readonly kind: 'bound_param'; readonly placeholder: SqlPlaceholder })
  | (SqlSpan & { readonly kind: 'quoted_identifier'; readonly body: SqlSpan })
  /** SQLite `"..."`: an identifier or a string literal (module doc); a reader must fail closed on both. */
  | (SqlSpan & { readonly kind: 'ambiguous_double_quoted'; readonly body: SqlSpan })
  | (SqlSpan & { readonly kind: 'word'; readonly text: string })
  | (SqlSpan & { readonly kind: 'operator'; readonly text: string })
  | (SqlSpan & { readonly kind: 'comment'; readonly style: 'line' | 'block' })
  | (SqlSpan & { readonly kind: 'executable_comment_open' })

/** Why a text has no one certain lexical reading. */
export type SqlUnreadableReason =
  | 'unterminated'
  | 'ambiguous_backslash'
  | 'malformed_dollar_tag'
  | 'malformed_blob'
  | 'ambiguous_variable'

export type SqlLexResult =
  | { readonly kind: 'lexed'; readonly tokens: readonly SqlToken[] }
  | { readonly kind: 'unreadable'; readonly reason: SqlUnreadableReason }

const isDigit = (ch: string): boolean => ch >= '0' && ch <= '9'
const isHexDigit = (ch: string): boolean =>
  isDigit(ch) || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F')
const isWordStart = (ch: string): boolean =>
  (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch === '_' || ch >= '\u0080'
const isWordPart = (ch: string): boolean => isWordStart(ch) || isDigit(ch) || ch === '$'

/** Index past the first position from `from` where `holds` fails. */
function skipWhile(sql: string, from: number, holds: (ch: string) => boolean): number {
  let i = from
  while (i < sql.length && holds(sql.charAt(i))) i += 1
  return i
}

/**
 * Index just past the quote closing the token opened before `from`. `ambiguous`: whether a backslash escapes depends
 * on server settings, so a text the two readings end differently has no certain reading.
 */
function quotedEnd(
  sql: string,
  from: number,
  quote: string,
  backslash: 'escapes' | 'ordinary' | 'ambiguous',
): number | SqlUnreadableReason {
  let i = from
  while (i < sql.length) {
    const ch = sql.charAt(i)
    if (ch === quote) {
      if (sql.charAt(i + 1) !== quote) return i + 1
      i += 2
    } else if (ch === '\\' && backslash === 'escapes') i += 2
    else if (ch === '\\' && backslash === 'ambiguous') {
      const end = skipWhile(sql, i, c => c === '\\')
      if ((end - i) % 2 === 1 && sql.charAt(end) === quote) return 'ambiguous_backslash'
      i = end
    } else i += 1
  }
  return 'unterminated'
}

/** Index past the block comment opened at `from` (Postgres nests them). */
function blockCommentEnd(sql: string, from: number, dialect: SqlDialect): number | 'unterminated' {
  let depth = 1
  let i = from + 2
  while (i < sql.length) {
    if (sql.startsWith('*/', i)) {
      i += 2
      depth -= 1
      if (depth === 0) return i
    } else if (dialect === 'postgres' && sql.startsWith('/*', i)) {
      depth += 1
      i += 2
    } else i += 1
  }
  return 'unterminated'
}

/** Index past the numeric literal at `from`: hex / octal / binary, or decimal with fraction and exponent. */
function numberEnd(sql: string, from: number): number {
  const radix = sql.charAt(from + 1).toLowerCase()
  if (sql.charAt(from) === '0' && (radix === 'x' || radix === 'o' || radix === 'b')) {
    const end = skipWhile(sql, from + 2, isHexDigit)
    if (end > from + 2) return end
  }
  const end = skipWhile(sql, from, ch => isDigit(ch) || ch === '.')
  if (sql.charAt(end).toLowerCase() !== 'e') return end
  const sign = sql.charAt(end + 1)
  const exponent = sign === '+' || sign === '-' ? end + 2 : end + 1
  return isDigit(sql.charAt(exponent)) ? skipWhile(sql, exponent, isDigit) : end
}

/** One lexed token, or why the text at its start has no certain reading. */
type Step = SqlToken | SqlUnreadableReason

/** A single-char-delimited token from `start` whose content opens at `bodyStart`. */
function quoted(
  sql: string,
  start: number,
  bodyStart: number,
  quote: string,
  backslash: 'escapes' | 'ordinary' | 'ambiguous',
  make: (end: number, body: SqlSpan) => SqlToken,
): Step {
  const end = quotedEnd(sql, bodyStart, quote, backslash)
  return typeof end === 'number' ? make(end, { start: bodyStart, end: end - 1 }) : end
}

/** The Postgres `$tag$ ... $tag$` literal opened at `start`. */
function dollarQuoted(sql: string, start: number): Step {
  const tagEnd = skipWhile(sql, start + 1, c => c !== '$' && isWordPart(c))
  if (sql.charAt(tagEnd) !== '$') return 'malformed_dollar_tag'
  const tag = sql.substring(start, tagEnd + 1)
  const close = sql.indexOf(tag, tagEnd + 1)
  if (close < 0) return 'unterminated'
  const body = { start: tagEnd + 1, end: close }
  return { kind: 'string_literal', delimiter: 'dollar', start, end: close + tag.length, body }
}

/** The SQLite bound parameter at `i` (`?`, `?n`, `:name`, `@name`, `$name`), or `null` when none starts there. */
function sqliteParam(sql: string, i: number): Step | null {
  const ch = sql.charAt(i)
  if (ch === '?') {
    const end = skipWhile(sql, i + 1, isDigit)
    const placeholder =
      end === i + 1
        ? ({ kind: 'positional' } as const)
        : ({ kind: 'numbered', text: sql.substring(i, end) } as const)
    return { kind: 'bound_param', placeholder, start: i, end }
  }
  if (ch !== ':' && ch !== '@' && ch !== '$') return null
  const end = skipWhile(sql, i + 1, isWordPart)
  if (sql.startsWith('::', end) || (end > i + 1 && sql.charAt(end) === '('))
    return 'ambiguous_variable'
  if (end === i + 1) return null
  const placeholder = { kind: 'named', text: sql.substring(i, end) } as const
  return { kind: 'bound_param', placeholder, start: i, end }
}

/** The SQLite tokens no other dialect reads this way, or `null`: the shared rules of {@link tokenAt} read the rest. */
function sqliteTokenAt(sql: string, i: number): Step | null {
  const ch = sql.charAt(i)
  if (ch === '"' || ch === '`') {
    const kind = ch === '"' ? 'ambiguous_double_quoted' : 'quoted_identifier'
    return quoted(sql, i, i + 1, ch, 'ordinary', (end, body) => ({ kind, start: i, end, body }))
  }
  if (ch === '[') {
    const close = sql.indexOf(']', i + 1)
    if (close < 0) return 'unterminated'
    const body = { start: i + 1, end: close }
    return { kind: 'quoted_identifier', start: i, end: close + 1, body }
  }
  if ((ch === 'x' || ch === 'X') && sql.charAt(i + 1) === "'") {
    const close = skipWhile(sql, i + 2, isHexDigit)
    if (sql.charAt(close) !== "'" || (close - i) % 2 !== 0) return 'malformed_blob'
    const body = { start: i + 2, end: close }
    return { kind: 'string_literal', delimiter: 'single', start: i, end: close + 1, body }
  }
  return sqliteParam(sql, i)
}

/** The token starting at non-whitespace index `i`. */
function tokenAt(sql: string, i: number, dialect: SqlDialect): Step {
  const sqlite = dialect === 'sqlite'
  const own = sqlite ? sqliteTokenAt(sql, i) : null
  if (own !== null) return own
  const postgres = dialect === 'postgres'
  const mysql = dialect === 'mysql'
  const ch = sql.charAt(i)
  const next = sql.charAt(i + 1)
  if (
    (mysql && ch === '#') ||
    (ch === '-' && next === '-' && (!mysql || sql.charAt(i + 2) <= ' '))
  ) {
    const end = skipWhile(sql, i, c => c !== '\n' && (!postgres || c !== '\r'))
    return { kind: 'comment', style: 'line', start: i, end }
  }
  if (ch === '/' && next === '*') {
    if (mysql && sql.charAt(i + 2) === '!')
      return { kind: 'executable_comment_open', start: i, end: i + 3 }
    const end = blockCommentEnd(sql, i, dialect)
    return typeof end === 'number' ? { kind: 'comment', style: 'block', start: i, end } : end
  }
  if (ch === "'") {
    return quoted(sql, i, i + 1, "'", sqlite ? 'ordinary' : 'ambiguous', (end, body) => ({
      kind: 'string_literal',
      delimiter: 'single',
      start: i,
      end,
      body,
    }))
  }
  if (ch === '"' && mysql) {
    return quoted(sql, i, i + 1, '"', 'ambiguous', (end, body) => ({
      kind: 'string_literal',
      delimiter: 'double',
      start: i,
      end,
      body,
    }))
  }
  if ((ch === '"' && !mysql) || (ch === '`' && mysql)) {
    return quoted(sql, i, i + 1, ch, 'ordinary', (end, body) => ({
      kind: 'quoted_identifier',
      start: i,
      end,
      body,
    }))
  }
  if (mysql && ch === '?') {
    return { kind: 'bound_param', placeholder: { kind: 'positional' }, start: i, end: i + 1 }
  }
  if (postgres && ch === '$' && isDigit(next)) {
    const end = skipWhile(sql, i + 1, isDigit)
    const placeholder = { kind: 'numbered', text: sql.substring(i, end) } as const
    return { kind: 'bound_param', placeholder, start: i, end }
  }
  if (postgres && ch === '$' && (next === '$' || isWordStart(next))) return dollarQuoted(sql, i)
  if (isDigit(ch) || (ch === '.' && isDigit(next)))
    return { kind: 'numeric_literal', start: i, end: numberEnd(sql, i) }
  if (isWordStart(ch)) {
    const end = skipWhile(sql, i, isWordPart)
    const text = sql.substring(i, end).toLowerCase()
    if (postgres && text === 'e' && sql.charAt(end) === "'") {
      return quoted(sql, i, end + 1, "'", 'escapes', (close, body) => ({
        kind: 'string_literal',
        delimiter: 'escape_single',
        start: i,
        end: close,
        body,
      }))
    }
    return { kind: 'word', text, start: i, end }
  }
  return { kind: 'operator', text: ch, start: i, end: i + 1 }
}

/** Lex one SQL text into its tokens, or `unreadable` when it cannot be read one certain way. */
export function lexSqlTokens(sql: string, dialect: SqlDialect): SqlLexResult {
  const tokens: SqlToken[] = []
  let i = 0
  while (i < sql.length) {
    if (sql.charAt(i) <= ' ') {
      i += 1
      continue
    }
    const step = tokenAt(sql, i, dialect)
    if (typeof step === 'string') return { kind: 'unreadable', reason: step }
    tokens.push(step)
    i = step.end
  }
  return { kind: 'lexed', tokens }
}

/** The SQL quote characters a host canary may place (`'` string literals; `"` MySQL string literals). */
export const isSqlQuote = (ch: string): boolean => ch === "'" || ch === '"'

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
export function sameToken(a: LexedText, i: number, b: LexedText, k: number): boolean {
  const [x, y] = [a.tokens[i], b.tokens[k]]
  return (
    x !== undefined &&
    y !== undefined &&
    x.kind === y.kind &&
    tokenText(a.text, x) === tokenText(b.text, y)
  )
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

/** Whether `ch` runs on in a word or number beside it (`$` opens a template variable, so it never does). */
const isRunChar = (ch: string): boolean =>
  (ch >= '0' && ch <= '9') ||
  (ch >= 'a' && ch <= 'z') ||
  (ch >= 'A' && ch <= 'Z') ||
  ch === '_' ||
  ch >= '\u0080'
/** The index past token `k` of `b` standing whole at `i` of `text`, else `-1`. */
export function tokenEndAt(text: string, i: number, b: LexedText, k: number): number {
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
