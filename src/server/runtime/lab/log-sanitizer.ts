/**
 * Log-only secret sanitizer (`layer: runtime`): the ONE redaction path for target server / SQL log lines leaving the
 * host (`target-log-reader.ts`, lab boot-failure excerpts in `lab-runner-base.ts`).
 *
 * A dedicated `EgressSanitizer` per reader is compiled from dynamic resolvers (the run's current secrets, the broker's
 * registered session secrets, planted canary markers / DB plant ledger values, the lab DB login passwords and the lab
 * container env values that pass `isAcceptableSecretNeedle`), so the shared run sanitizer is never mutated. Every
 * registered value is also matched in its SQL-escaped spellings (`'` -> `''`, `'` -> `\'`) on top of the matcher's own
 * encoding variants. Wire syntax only, no regex `replace`:
 *   - `maskSqlLiterals`: a state-machine tokenizer masks every SQL string / hex / dollar-quoted literal to `?`; a literal
 *     is masked under BOTH backslash conventions (standard-conforming and MySQL escapes) so neither can leak a value;
 *   - DSN userinfo (`scheme://user:pass@`) becomes `scheme://[redacted:dsn]@`;
 *   - a head-truncated chunk drops its partial first line; a line past `MAX_EXACT_SECRET_CHARS` (the matcher's needle
 *     prefix bound) is clipped and masked as a preview (a secret straddling the cut is masked from its first char).
 * Fail closed: a throwing resolver or matcher yields only `[redacted:sanitizer_error]`, never the raw text.
 */
import { createEgressSanitizer, type EgressSanitizer } from '../../boundary/egress/sanitizer.ts'
import { isAcceptableSecretNeedle } from '../../boundary/custody/vault-secret-needles.ts'
import { MAX_EXACT_SECRET_CHARS, type NamedSecret } from '../../redact.ts'
import type { LogSanitizerPort } from '../../core/ports/kovo-scan-runtime-logs.ts'
import type { DbConnection } from './db-plant.ts'
import type { DockerRunner } from './lab-proxy-spec.ts'
import { assertNever } from '../../../shared/run-status.ts'

const SANITIZER_ERROR_PLACEHOLDER = '[redacted:sanitizer_error]'
const DSN_PLACEHOLDER = '[redacted:dsn]'
const CLIPPED_LINE_NOTE = ' [line clipped]'

/** Every source of values a log line must never carry; each resolver is read on every sanitize call (live sets). */
export interface TargetLogSecretSources {
  /** The run's current secrets (`currentSecrets`: persona passwords, cookies, CSRF, minted tokens). */
  readonly runSecrets: () => readonly NamedSecret[]
  /** The broker's registered session secrets (`broker.getRegisteredSecrets`). */
  readonly brokerSecrets: () => readonly NamedSecret[]
  /** Planted canary markers and DB plant ledger values. */
  readonly canaryValues: () => readonly string[]
  /** Lab DB logins: every `password_env` password is a secret. */
  readonly dbConnections: () => readonly DbConnection[]
  /** Lab container env values (only those passing `isAcceptableSecretNeedle` become needles). */
  readonly containerEnvValues: () => readonly string[]
}

/** The secret sources of a lab container outside any run (a boot-failure excerpt): its own env values only. */
export function labEnvSecretSources(env: readonly string[]): TargetLogSecretSources {
  const none = (): readonly never[] => []
  return {
    runSecrets: none,
    brokerSecrets: none,
    canaryValues: none,
    dbConnections: none,
    containerEnvValues: () => env,
  }
}

/** The SQL-escaped spellings of `value` a query log may print (`''` standard, `\'` MySQL / Postgres `E''`). */
function sqlEscapedVariants(value: string): string[] {
  if (!value.includes("'")) return []
  return [value.replaceAll("'", "''"), value.replaceAll("'", "\\'")]
}

function collectSecrets(sources: TargetLogSecretSources): NamedSecret[] {
  const out: NamedSecret[] = []
  const add = (value: string, placeholder: string): void => {
    if (value.length === 0) return
    out.push({ value, placeholder })
    for (const variant of sqlEscapedVariants(value)) out.push({ value: variant, placeholder })
  }
  for (const s of sources.runSecrets()) add(s.value, s.placeholder)
  for (const s of sources.brokerSecrets()) add(s.value, s.placeholder)
  for (const v of sources.canaryValues()) add(v, '[redacted:canary]')
  for (const conn of sources.dbConnections())
    if (conn.engine !== 'sqlite' && conn.auth.kind === 'password_env')
      add(conn.auth.password, '[redacted:db_password]')
  for (const v of sources.containerEnvValues())
    if (isAcceptableSecretNeedle(v)) add(v.trim(), '[redacted:lab_env]')
  return out
}

// ------------------------------------------------------------------------------------------------ SQL literals

const isIdentChar = (ch: string | undefined): boolean =>
  ch !== undefined &&
  ((ch >= 'a' && ch <= 'z') ||
    (ch >= 'A' && ch <= 'Z') ||
    (ch >= '0' && ch <= '9') ||
    ch === '_' ||
    ch === '$')

const isHexDigit = (ch: string | undefined): boolean =>
  ch !== undefined &&
  ((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F'))

/** Prefix letters of a quoted literal: `E'..'` (escapes), `X'..'` / `B'..'` (bit strings), `N'..'` (national). */
const LITERAL_PREFIXES = 'EeXxBbNn'

interface Span {
  readonly start: number
  readonly end: number
}

/** A literal left open at the end of a line: the next physical line of the same record starts inside it. */
type OpenLiteral =
  | { readonly kind: 'quoted'; readonly backslashEscapes: boolean }
  | { readonly kind: 'dollar'; readonly tag: string }

/** End (exclusive) of `open`'s literal whose body starts at `from`; `null` when it is still open at the end of `sql`. */
function literalEnd(sql: string, from: number, open: OpenLiteral): number | null {
  switch (open.kind) {
    case 'quoted': {
      let j = from
      while (j < sql.length) {
        const ch = sql[j]
        if (ch === '\\' && open.backslashEscapes) j += 2
        else if (ch === "'" && sql[j + 1] === "'") j += 2
        else if (ch === "'") return j + 1
        else j += 1
      }
      return null
    }
    case 'dollar': {
      const close = sql.indexOf(open.tag, from)
      return close === -1 ? null : close + open.tag.length
    }
    default:
      return assertNever(open, 'Unhandled OpenLiteral')
  }
}

/** Literal spans of `sql` under one backslash convention, entered inside `entry`; `open` is the literal left open. */
function literalSpans(
  sql: string,
  backslashEscapes: boolean,
  entry: OpenLiteral | null,
): { readonly spans: Span[]; readonly open: OpenLiteral | null } {
  const spans: Span[] = []
  let i = 0
  const take = (start: number, from: number, lit: OpenLiteral): OpenLiteral | null => {
    const end = literalEnd(sql, from, lit)
    spans.push({ start, end: end ?? sql.length })
    i = end ?? sql.length
    return end === null ? lit : null
  }
  if (entry !== null && take(0, 0, entry) !== null) return { spans, open: entry }
  while (i < sql.length) {
    const ch = sql[i]!
    const boundary = !isIdentChar(sql[i - 1])
    if (ch === "'") {
      const open = take(i, i + 1, { kind: 'quoted', backslashEscapes })
      if (open !== null) return { spans, open }
    } else if (boundary && LITERAL_PREFIXES.includes(ch) && sql[i + 1] === "'") {
      const escapes = backslashEscapes || ch === 'E' || ch === 'e'
      const open = take(i, i + 2, { kind: 'quoted', backslashEscapes: escapes })
      if (open !== null) return { spans, open }
    } else if (
      boundary &&
      ch === '0' &&
      (sql[i + 1] === 'x' || sql[i + 1] === 'X') &&
      isHexDigit(sql[i + 2])
    ) {
      let j = i + 2
      while (isHexDigit(sql[j])) j += 1
      spans.push({ start: i, end: j })
      i = j
    } else if (boundary && ch === '$' && !(sql[i + 1]! >= '0' && sql[i + 1]! <= '9')) {
      let k = i + 1
      while (k < sql.length && isIdentChar(sql[k]) && sql[k] !== '$') k += 1
      if (sql[k] !== '$') {
        i = k
        continue
      }
      const open = take(i, k + 1, { kind: 'dollar', tag: sql.slice(i, k + 1) })
      if (open !== null) return { spans, open }
    } else i += 1
  }
  return { spans, open: null }
}

/**
 * Postgres's error-detail grammar prints row values UNQUOTED: `Key (<cols>)=(<values>) ...` (unique / FK / exclusion
 * violations) and `Failing row contains (<values>).` (NOT NULL / CHECK). Each value list is a span from its opening
 * paren to the line's last `)` (a value may itself hold parens; over-masking the tail is fail closed) or, when the
 * line holds none past it, to the end of the line (a value broken across lines).
 */
const PG_KEY_DETAIL = 'Key ('
const PG_KEY_VALUES = ')=('
const PG_FAILING_ROW = 'Failing row contains ('

function pgDetailValueSpans(line: string): Span[] {
  const spans: Span[] = []
  const lastClose = line.lastIndexOf(')')
  const valuesFrom = (open: number): void => {
    spans.push({ start: open, end: lastClose > open ? lastClose + 1 : line.length })
  }
  for (let at = line.indexOf(PG_KEY_DETAIL); at !== -1; at = line.indexOf(PG_KEY_DETAIL, at + 1)) {
    const values = line.indexOf(PG_KEY_VALUES, at + PG_KEY_DETAIL.length)
    if (values !== -1) valuesFrom(values + PG_KEY_VALUES.length - 1)
  }
  const row = line.indexOf(PG_FAILING_ROW)
  if (row !== -1) valuesFrom(row + PG_FAILING_ROW.length - 1)
  return spans
}

/** `sql` with every (merged) span replaced by `?`. */
function maskSpans(sql: string, unsorted: readonly Span[]): string {
  const spans = [...unsorted].sort((a, b) => a.start - b.start)
  let out = ''
  let from = 0
  let i = 0
  while (i < spans.length) {
    const start = spans[i]!.start
    let end = spans[i]!.end
    i += 1
    while (i < spans.length && spans[i]!.start < end) {
      end = Math.max(end, spans[i]!.end)
      i += 1
    }
    out += `${sql.slice(from, start)}?`
    from = end
  }
  return out + sql.slice(from)
}

/**
 * One lexer hypothesis for the start of a physical line: the backslash convention plus the literal the line is entered
 * inside (`null`: the line starts outside any literal).
 */
interface LineHypothesis {
  readonly backslashEscapes: boolean
  readonly entry: OpenLiteral | null
}

/**
 * Literal state carried between the physical lines of one SQL log stream. A line never proves whether it continues the
 * previous record (a multi-line literal) or starts a new one (the previous line held a stray quote), so `tracking`
 * keeps EVERY literal a previous line may have left open; the fresh start is always added per line, never stored.
 * `lost`: a clipped line dropped its unread rest, so no hypothesis set covers the truth any more.
 */
type LineLiteralState =
  | { readonly kind: 'tracking'; readonly carried: readonly LineHypothesis[] }
  | { readonly kind: 'lost' }

const openLiteralKey = (open: OpenLiteral): string => {
  switch (open.kind) {
    case 'quoted':
      return `q${open.backslashEscapes ? 1 : 0}`
    case 'dollar':
      return `d${open.tag}`
    default:
      return assertNever(open, 'Unhandled OpenLiteral')
  }
}

/**
 * A stateful masker over the consecutive physical lines of one SQL log stream. Each line is lexed under every
 * hypothesis (both backslash conventions, starting fresh AND inside every literal an earlier line may have left open)
 * and the union of all their spans is masked, so neither a literal continued across a line break nor a stray quote
 * followed by a balanced literal can leak a value (fail closed: ambiguity over-masks, never guesses). A clipped line
 * drops its unread rest, so the literal state after it is unknown: every later line masks to `?`.
 */
function createSqlLiteralLineMasker(): (line: string, clipped: boolean) => string {
  let state: LineLiteralState = { kind: 'tracking', carried: [] }
  return (line, clipped) => {
    switch (state.kind) {
      case 'lost':
        return '?'
      case 'tracking': {
        const hypotheses: LineHypothesis[] = [
          { backslashEscapes: false, entry: null },
          { backslashEscapes: true, entry: null },
          ...state.carried,
        ]
        const spans: Span[] = pgDetailValueSpans(line)
        const carried = new Map<string, LineHypothesis>()
        for (const h of hypotheses) {
          const lexed = literalSpans(line, h.backslashEscapes, h.entry)
          spans.push(...lexed.spans)
          if (lexed.open === null) continue
          const next = { backslashEscapes: h.backslashEscapes, entry: lexed.open }
          carried.set(`${h.backslashEscapes ? 1 : 0}:${openLiteralKey(lexed.open)}`, next)
        }
        state = clipped ? { kind: 'lost' } : { kind: 'tracking', carried: [...carried.values()] }
        return maskSpans(line, spans)
      }
      default:
        return assertNever(state, 'Unhandled LineLiteralState')
    }
  }
}

/**
 * `rawSql` with every literal value replaced by `?`: `'..'` (`''` escapes), `E'..'` (`\'` escapes), `X'..'` / `B'..'` /
 * `N'..'`, `0x..`, `$tag$..$tag$`, the quoted values of a Postgres `DETAIL: parameters: $1 = '..'` record and the
 * unquoted value lists of a Postgres `Key (..)=(..)` / `Failing row contains (..)` detail (`pgDetailValueSpans`). Spans are
 * the union of both backslash conventions (fail closed); an unterminated literal masks to the end of the record. One
 * whole record only: a stream of physical log lines goes through `sqlLineSanitize` (literal state carried per line).
 */
export function maskSqlLiterals(rawSql: string): string {
  return createSqlLiteralLineMasker()(rawSql, false)
}

// ------------------------------------------------------------------------------------------------ DSN userinfo

const isSchemeChar = (ch: string | undefined): boolean =>
  ch !== undefined && (isIdentChar(ch) || ch === '+' || ch === '.' || ch === '-')

const AUTHORITY_STOP = '/?#"\'<>`'

const isAuthorityStop = (ch: string): boolean => AUTHORITY_STOP.includes(ch) || ch.trim() === ''

/** `scheme://user:pass@host` -> `scheme://[redacted:dsn]@host` (RFC 3986 authority syntax; last `@` wins). */
export function maskDsnUserinfo(text: string): string {
  let out = ''
  let from = 0
  let at = text.indexOf('://')
  while (at !== -1) {
    const authStart = at + 3
    let end = authStart
    let lastAt = -1
    while (end < text.length && !isAuthorityStop(text[end]!)) {
      if (text[end] === '@') lastAt = end
      end += 1
    }
    if (isSchemeChar(text[at - 1]) && lastAt > authStart) {
      out += `${text.slice(from, authStart)}${DSN_PLACEHOLDER}`
      from = lastAt
    }
    at = text.indexOf('://', Math.max(end, authStart))
  }
  return out + text.slice(from)
}

// ------------------------------------------------------------------------------------------------ sanitizer

function guarded(fn: () => string): string {
  try {
    return fn()
  } catch {
    // Fail closed: a resolver or matcher fault never lets the raw line through.
    return SANITIZER_ERROR_PLACEHOLDER
  }
}

/** One line: DSN userinfo masked, then exact + heuristic redaction; past the needle bound it is a clipped preview. */
function redactLine(egress: EgressSanitizer, line: string, clipped: boolean): string {
  const masked = maskDsnUserinfo(line)
  if (masked.length > MAX_EXACT_SECRET_CHARS)
    return egress.redactPreview(masked.slice(0, MAX_EXACT_SECRET_CHARS), true) + CLIPPED_LINE_NOTE
  return egress.redactPreview(masked, clipped)
}

/** The log-only sanitizer over `sources` (its own matcher; the shared run sanitizer is never touched). */
export function createTargetLogSanitizer(sources: TargetLogSecretSources): LogSanitizerPort {
  const egress = createEgressSanitizer({
    secrets: () => collectSecrets(sources),
    minSecretLength: 4,
  })
  return {
    sanitizeServerChunk: (raw, opts) =>
      guarded(() => {
        let text = raw
        if (opts?.headTruncated === true) {
          const nl = text.indexOf('\n')
          text = nl === -1 ? '' : text.slice(nl + 1)
        }
        const lines = text.split('\n')
        const last = lines.length - 1
        return lines
          .map((line, i) => redactLine(egress, line, opts?.tailTruncated === true && i === last))
          .join('\n')
      }),
    sanitizeSqlStatement: rawSql =>
      guarded(() => redactLine(egress, maskSqlLiterals(rawSql), false)),
  }
}

// ------------------------------------------------------------------------------------------------ line streams

/** Sanitizes one complete (or clipped) line. */
export type LogLineSanitize = (line: string, clipped: boolean) => string

export interface LogLineStream {
  /** Sanitized complete lines of `chunk` (a line split across chunks or a multi-byte char is carried). */
  push(chunk: Uint8Array): string[]
  /** Sanitized final partial line (`tailTruncated`: masked as a cut preview). */
  end(tailTruncated: boolean): string[]
}

/**
 * Streaming byte -> sanitized-line decoder (`TextDecoder` stream mode). `headTruncated` drops through the first
 * newline (a cut line may start mid-secret); a carry past `MAX_EXACT_SECRET_CHARS` is flushed as a clipped preview and
 * the rest of that line is dropped, so carry memory stays bounded and no secret suffix escapes.
 */
export function createLogLineStream(
  sanitize: LogLineSanitize,
  opts: { readonly headTruncated: boolean },
): LogLineStream {
  const decoder = new TextDecoder('utf-8')
  let carry = ''
  let dropping = opts.headTruncated
  const feed = (text: string): string[] => {
    const out: string[] = []
    let start = 0
    for (let nl = text.indexOf('\n'); nl !== -1; nl = text.indexOf('\n', start)) {
      const piece = text.slice(start, nl)
      start = nl + 1
      if (dropping) {
        dropping = false
        carry = ''
        continue
      }
      const line = carry + piece
      carry = ''
      out.push(sanitize(line.endsWith('\r') ? line.slice(0, -1) : line, false))
    }
    if (dropping) return out
    carry += text.slice(start)
    if (carry.length > MAX_EXACT_SECRET_CHARS) {
      out.push(sanitize(carry, true))
      carry = ''
      dropping = true
    }
    return out
  }
  return {
    push: chunk => feed(decoder.decode(chunk, { stream: true })),
    end: tailTruncated => {
      const out = feed(decoder.decode())
      if (!dropping && carry.length > 0) out.push(sanitize(carry, tailTruncated))
      carry = ''
      return out
    },
  }
}

/** Per-line server sanitize through the port (`clipped`: masked as a cut preview). */
export const serverLineSanitize =
  (sanitizer: LogSanitizerPort): LogLineSanitize =>
  (line, clipped) =>
    sanitizer.sanitizeServerChunk(line, { tailTruncated: clipped })

/**
 * Per-line SQL-log sanitize for ONE stream of physical lines (a fresh literal state per call): literals are masked
 * across line breaks (`createSqlLiteralLineMasker`), then registered secrets are redacted.
 */
export function sqlLineSanitize(sanitizer: LogSanitizerPort): LogLineSanitize {
  const mask = createSqlLiteralLineMasker()
  return (line, clipped) =>
    sanitizer.sanitizeServerChunk(mask(line, clipped), { tailTruncated: clipped })
}

/**
 * The newest `maxBytes` of `raw`, newline-aligned (a cut partial first line is dropped) and sanitized line by line
 * through `lineSanitize(sanitizer)` (`sqlLineSanitize` for DB-shaped output, `serverLineSanitize` otherwise).
 */
export function redactedLogTail(
  raw: string,
  maxBytes: number,
  sanitizer: LogSanitizerPort,
  lineSanitize: (sanitizer: LogSanitizerPort) => LogLineSanitize,
): { readonly text: string; readonly truncated: boolean; readonly totalBytes: number } {
  const bytes = Buffer.from(raw, 'utf8')
  const truncated = bytes.length > maxBytes
  const stream = createLogLineStream(lineSanitize(sanitizer), { headTruncated: truncated })
  const kept = truncated ? bytes.subarray(bytes.length - maxBytes) : bytes
  const lines = [...stream.push(kept), ...stream.end(false)]
  return { text: lines.join('\n'), truncated, totalBytes: bytes.length }
}

/**
 * The env values of `container` (`inspect {{json .Config.Env}}`; an empty / null / non-list env is empty), the lab-env secret
 * source of a boot-failure excerpt. Throws when the engine cannot answer: the caller withholds the logs.
 */
export async function labContainerEnvValues(
  docker: DockerRunner,
  container: string,
  signal: AbortSignal,
): Promise<string[]> {
  const out = (
    await docker(
      ['inspect', '--type', 'container', '--format', '{{json .Config.Env}}', container],
      signal,
    )
  ).trim()
  const raw = out.length === 0 ? null : (JSON.parse(out) as unknown)
  if (!Array.isArray(raw)) return []
  return raw
    .filter((kv): kv is string => typeof kv === 'string' && kv.includes('='))
    .map(kv => kv.slice(kv.indexOf('=') + 1))
}
