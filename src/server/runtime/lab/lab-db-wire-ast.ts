/**
 * Live `db_wire_ast` facts: turns one SQL command the `kovo-db-tap` decoded (before any redaction) into a digest-only
 * record on the run's {@link LabPhysicalSensorJournal}. NoSQL protocols carry no SQL text and yield no record.
 *
 * The skeleton is the command's token shape from SQL lexical grammar alone (the shared `core/text/sql-tokens.ts` lexer;
 * no keyword lists, no regexes): literals, bound placeholders and quoted identifiers become markers, comments and
 * whitespace vanish, a numeric sign folds into its literal, and a list of values (or of one-value rows) collapses, so a
 * value that stays a value never changes it.
 *
 * Fail closed: a command whose reading depends on server settings the wire does not show (an odd backslash run before a
 * closing quote), an unterminated token, lossy text, an unattested peer, or a stream the decoder gave up on is recorded
 * as `unread` with no canary digests. `requestCorrelationId` names the tapped DB connection: the wire carries no
 * exchange id, and the host never guesses one, so the kernel leaves such a record uncorrelated.
 */
import { createHash } from 'node:crypto'
import { lexSqlTokens, type SqlDialect } from '../../core/text/sql-tokens.ts'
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
    if (sameRow && open === '(' && close === ')' && comma === ',' && isValue) this.tokens.splice(-4)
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
  const lexed = lexSqlTokens(sql, dialect)
  if (lexed.kind === 'unreadable') return null
  const out = new Skeleton()
  const bound = new Set<string>()
  for (const token of lexed.tokens) {
    switch (token.kind) {
      case 'comment':
        break
      case 'executable_comment_open':
        out.tokens.push('/*!')
        break
      case 'string_literal':
        out.value(LITERAL)
        break
      case 'quoted_identifier':
        out.tokens.push(QUOTED)
        break
      case 'bound_param':
        bound.add(
          token.placeholder.kind === 'numbered' ? token.placeholder.text : String(token.start),
        )
        out.value(BOUND)
        break
      case 'numeric_literal':
        out.number()
        break
      case 'word':
        out.tokens.push(token.text)
        break
      case 'operator':
        out.punctuation(token.text)
        break
      default:
        return unknownToken(token)
    }
  }
  return { tokens: out.tokens, boundParamCount: bound.size }
}

const unknownToken = (_token: never): null => null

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
