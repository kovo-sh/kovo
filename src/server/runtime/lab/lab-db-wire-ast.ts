/**
 * Live `db_wire_ast` facts: turns one SQL command the `kovo-db-tap` decoded (before any redaction) into a digest-only
 * record on the run's {@link LabPhysicalSensorJournal}. NoSQL protocols carry no SQL text and yield no record.
 *
 * The skeleton is the command's token shape from SQL lexical grammar alone (no keyword lists, no regexes): literals,
 * bound placeholders and quoted identifiers become markers, comments and whitespace vanish, a numeric sign folds into
 * its literal, and a list of values (or of one-value rows) collapses, so a value that stays a value never changes it.
 *
 * Fail closed: a command whose reading depends on server settings the wire does not show (an odd backslash run before a
 * closing quote), an unterminated token, lossy text, an unattested peer, or a stream the decoder gave up on is recorded
 * as `unread` with no canary digests. `requestCorrelationId` names the tapped DB connection: the wire carries no
 * exchange id, and the host never guesses one, so the kernel leaves such a record uncorrelated.
 */
import { createHash } from 'node:crypto'
import type { LabNetworkPeerAttestation } from './lab-proxy-egress-sink.ts'
import type { DbWireEvent } from './lab-db-wire-codecs.ts'
import type { LabPhysicalSensorJournal } from './physical-sensor-envelope.ts'

/** The journal surface a tap writes: seal one record, digest the watched secrets in raw command bytes. */
export type DbWireAstJournal = Pick<LabPhysicalSensorJournal, 'record' | 'watchedSecretDigestsIn'>

/** One decoded tap event as observed: unredacted (host memory only), with its connection and attested peer. */
export interface DbWireObservation {
  readonly event: DbWireEvent
  /** Host-unique id of the tapped client connection. */
  readonly connectionId: string
  readonly peer: LabNetworkPeerAttestation
}

type SqlDialect = 'postgres' | 'mysql'
type WireCommand =
  | { readonly kind: 'sql'; readonly dialect: SqlDialect; readonly sql: string }
  | { readonly kind: 'unreadable' }
  | { readonly kind: 'no_command' }

function commandOf(event: DbWireEvent): WireCommand {
  if (event.protocol === 'mongo' || event.protocol === 'redis') return { kind: 'no_command' }
  if ('kind' in event) return { kind: 'unreadable' }
  if ('sql' in event) return { kind: 'sql', dialect: event.protocol, sql: event.sql }
  // The decoder reports a COM_QUERY with attributes without its text.
  return 'attributeCount' in event ? { kind: 'unreadable' } : { kind: 'no_command' }
}

// Markers contain `<`, so no word or single-character punctuation token can equal one.
const LITERAL = '<literal>'
const BOUND = '<bound>'
const QUOTED = '<quoted>'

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
 * Index just past the quote closing the token opened before `from`; `null` when unterminated. `ambiguous`: whether a
 * backslash escapes depends on server settings, so a text the two readings end differently is `null` too.
 */
function quotedEnd(
  sql: string,
  from: number,
  quote: string,
  backslash: 'escapes' | 'ordinary' | 'ambiguous',
): number | null {
  let i = from
  while (i < sql.length) {
    const ch = sql.charAt(i)
    if (ch === quote) {
      if (sql.charAt(i + 1) !== quote) return i + 1
      i += 2
    } else if (ch === '\\' && backslash === 'escapes') i += 2
    else if (ch === '\\' && backslash === 'ambiguous') {
      const end = skipWhile(sql, i, c => c === '\\')
      if ((end - i) % 2 === 1 && sql.charAt(end) === quote) return null
      i = end
    } else i += 1
  }
  return null
}

/** Index past the block comment opened at `from` (Postgres nests them); `null` when unterminated. */
function blockCommentEnd(sql: string, from: number, dialect: SqlDialect): number | null {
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
  return null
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

/** The token shape under construction, normalizing value lists as they arrive. */
class Skeleton {
  readonly tokens: string[] = []

  /** A literal or placeholder; `v , v` collapses to `v`. */
  value(marker: typeof LITERAL | typeof BOUND): void {
    if (this.tokens.at(-1) === ',' && this.tokens.at(-2) === marker) this.tokens.pop()
    else this.tokens.push(marker)
  }

  /** A numeric literal: a sign that no left operand precedes belongs to the literal. */
  number(): void {
    const sign = this.tokens.at(-1)
    const left = this.tokens.at(-2)
    const hasOperand =
      left === ')' || left === ']' || left === LITERAL || left === BOUND || left === QUOTED
    if ((sign === '-' || sign === '+') && !hasOperand) this.tokens.pop()
    this.value(LITERAL)
  }

  /** One punctuation character; `( v ) , ( v )` collapses to `( v )`. */
  punctuation(ch: string): void {
    this.tokens.push(ch)
    const [open, value, close, comma, ...row] = this.tokens.slice(-7)
    const sameRow = row.length === 3 && row[0] === open && row[1] === value && row[2] === close
    const isValue = value === LITERAL || value === BOUND
    if (sameRow && open === '(' && close === ')' && comma === ',' && isValue)
      this.tokens.splice(-4)
  }
}

interface SqlShape {
  readonly tokens: readonly string[]
  readonly boundParamCount: number
}

/** Lex one command into its token shape; `null` when it cannot be read one certain way. */
function sqlShapeOf(sql: string, dialect: SqlDialect): SqlShape | null {
  // The wire codec decodes text as UTF-8: a replacement character means the raw bytes were something else.
  if (sql.includes('\uFFFD')) return null
  const out = new Skeleton()
  const bound = new Set<string>()
  const mysql = dialect === 'mysql'
  let i = 0
  while (i < sql.length) {
    const ch = sql.charAt(i)
    const next = sql.charAt(i + 1)
    let end: number | null = i + 1
    if (ch <= ' ') {
      i += 1
      continue
    }
    if (
      (mysql && ch === '#') ||
      (ch === '-' && next === '-' && (!mysql || sql.charAt(i + 2) <= ' '))
    ) {
      end = skipWhile(sql, i, c => c !== '\n' && (mysql || c !== '\r'))
    } else if (ch === '/' && next === '*') {
      // MySQL executes the body of a `/*! ... */` comment, so it stays part of the shape.
      if (mysql && sql.charAt(i + 2) === '!') {
        out.tokens.push('/*!')
        end = i + 3
      } else end = blockCommentEnd(sql, i, dialect)
    } else if (ch === "'") {
      end = quotedEnd(sql, i + 1, "'", 'ambiguous')
      out.value(LITERAL)
    } else if (ch === '"') {
      end = quotedEnd(sql, i + 1, '"', mysql ? 'ambiguous' : 'ordinary')
      if (mysql) out.value(LITERAL)
      else out.tokens.push(QUOTED)
    } else if (mysql && ch === '`') {
      end = quotedEnd(sql, i + 1, '`', 'ordinary')
      out.tokens.push(QUOTED)
    } else if (mysql && ch === '?') {
      bound.add(String(i))
      out.value(BOUND)
    } else if (!mysql && ch === '$' && isDigit(next)) {
      end = skipWhile(sql, i + 1, isDigit)
      bound.add(sql.substring(i, end))
      out.value(BOUND)
    } else if (!mysql && ch === '$' && (next === '$' || isWordStart(next))) {
      const tagEnd = skipWhile(sql, i + 1, c => c !== '$' && isWordPart(c))
      if (sql.charAt(tagEnd) !== '$') return null
      const tag = sql.substring(i, tagEnd + 1)
      const close = sql.indexOf(tag, tagEnd + 1)
      end = close < 0 ? null : close + tag.length
      out.value(LITERAL)
    } else if (isDigit(ch) || (ch === '.' && isDigit(next))) {
      end = numberEnd(sql, i)
      out.number()
    } else if (isWordStart(ch)) {
      end = skipWhile(sql, i, isWordPart)
      const word = sql.substring(i, end).toLowerCase()
      // `E'...'`: the prefix belongs to the literal (client escapers add it only for some values).
      if (!mysql && word === 'e' && sql.charAt(end) === "'") {
        end = quotedEnd(sql, end + 1, "'", 'escapes')
        out.value(LITERAL)
      } else out.tokens.push(word)
    } else out.punctuation(ch)
    if (end === null) return null
    i = end
  }
  return { tokens: out.tokens, boundParamCount: bound.size }
}

const sha256Hex = (text: string): string => createHash('sha256').update(text).digest('hex')

/** Journal the `db_wire_ast` fact of one tapped event, if it carries (or may have carried) an SQL command. */
export function recordDbWireAst(journal: DbWireAstJournal, observed: DbWireObservation): void {
  const command = commandOf(observed.event)
  if (command.kind === 'no_command') return
  const base = {
    kind: 'db_wire_ast',
    peer: { kind: 'host_observer' },
    requestCorrelationId: observed.connectionId,
  } as const
  const shape =
    command.kind === 'sql' && observed.peer.kind === 'attested'
      ? sqlShapeOf(command.sql, command.dialect)
      : null
  if (command.kind === 'unreadable' || shape === null) {
    journal.record(
      {
        ...base,
        rawCommandCanaryDigests: [],
        normalizedAstSkeletonHash: sha256Hex('unread'),
        boundParamCount: 0,
      },
      { kind: 'unread', reason: 'read_failed' },
    )
    return
  }
  const bytes = Buffer.from(command.sql, 'utf8')
  journal.record(
    {
      ...base,
      rawCommandCanaryDigests: journal.watchedSecretDigestsIn(bytes),
      normalizedAstSkeletonHash: sha256Hex(JSON.stringify([command.dialect, shape.tokens])),
      boundParamCount: shape.boundParamCount,
    },
    { kind: 'bytes', bytes },
  )
}
