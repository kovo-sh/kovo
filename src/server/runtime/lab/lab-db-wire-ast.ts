/**
 * Live `db_wire_ast` facts: turns one SQL command the `kovo-db-tap` decoded (before any redaction) into a digest-only
 * record on the run's {@link LabPhysicalSensorJournal}. NoSQL protocols carry no SQL text and yield no record.
 *
 * `normalizedAstSkeletonHash` (the sealed port field) is the digest of the command as sent, with its dialect: the host
 * derives no shape from it. The shared `core/text/sql-tokens.ts` lexer only attests that the command reads one certain
 * way and counts its bound placeholders.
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

/** Distinct bound placeholders of one command; `null` when it cannot be read one certain way. */
function boundParamCountOf(sql: string, dialect: SqlDialect): number | null {
  // The wire codec decodes text as UTF-8: a replacement character means the raw bytes were something else.
  if (sql.includes('\uFFFD')) return null
  const lexed = lexSqlTokens(sql, dialect)
  if (lexed.kind === 'unreadable') return null
  const bound = lexed.tokens.flatMap(token => {
    if (token.kind !== 'bound_param') return []
    const { placeholder } = token
    return [placeholder.kind === 'positional' ? String(token.start) : placeholder.text]
  })
  return new Set(bound).size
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
  const boundParamCount =
    command.kind === 'sql' && observed.peer.kind === 'attested'
      ? boundParamCountOf(command.sql, command.dialect)
      : null
  if (command.kind === 'unreadable' || boundParamCount === null) {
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
      normalizedAstSkeletonHash: sha256Hex(JSON.stringify([command.dialect, command.sql])),
      boundParamCount,
    },
    { kind: 'bytes', bytes },
  )
}
