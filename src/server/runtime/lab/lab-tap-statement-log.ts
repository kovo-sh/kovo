/**
 * Council 2 M2 (Seam Edge `E3`, `kovo-db-tap` half; `layer: runtime`): the SQL statements a lab's DB taps decoded,
 * as a bracketed statement journal. Step 0 keeps the tap for MySQL / MariaDB (a failed binary-protocol prepare leaves
 * no `general_log` row) and for a Postgres server whose app role is a superuser (it may `SET log_statement = 'none'`,
 * so its cloned `csvlog` journal reads `unattested`); the tap sees every byte the client sent on a plaintext wire.
 *
 * Retention is structural: a statement is kept only while a bracket is open ({@link LabTapStatementLog.open}: the
 * host opens one right before a 1-request statement probe and closes it right after), so a run's log holds nothing
 * between probes. A bracket reads in the cloned-server journal's own shape (`ForkStatementRead`), so the prove host
 * seals both journals through one path:
 *   - `simple` (a Postgres simple `Query`, a MySQL `COM_QUERY`) or `prepare` (a Postgres `Parse` / MySQL
 *     `COM_STMT_PREPARE` template: a bound value never rides it);
 *   - fail closed: an SQL-protocol event the decoder could not read (TLS / compressed `opaque`, `decode_failed`,
 *     `stream_truncated`, a `COM_QUERY` with attributes) or a statement from a peer the host could not attest makes the
 *     bracket `truncated`: a statement the host could not read may be the one the probe caused.
 * MongoDB / Redis carry no SQL statement and never enter a log; session events (startup, bind, execute) are skipped.
 *
 * Drain fence: the taps stream statements to the host asynchronously, so the probe's HTTP response can land before the
 * host has decoded a statement the probe caused. A bracket closes only after the log's {@link TapDrainFence} settled
 * (the tee hands a frame to the host stream before it forwards the bytes to the DB, and the fence waits until every
 * byte already on a host stream is decoded); a fence that cannot settle makes the bracket `truncated`.
 */
import type { DbWireEvent } from './lab-db-wire-codecs.ts'
import type {
  ForkStatement,
  ForkStatementKind,
  ForkStatementRead,
} from './lab-fork-statement-journal.ts'
import type { LabNetworkPeerAttestation } from './lab-proxy-egress-sink.ts'

/** One decoded tap event as observed: unredacted (host memory only), with its connection and attested peer. */
export interface DbWireObservation {
  readonly event: DbWireEvent
  /** Host-unique id of the tapped client connection. */
  readonly connectionId: string
  readonly peer: LabNetworkPeerAttestation
}

/** The SQL dialects a tap decodes statements of (MariaDB speaks the MySQL protocol). */
export type TapStatementEngine = 'postgres' | 'mysql'

type TapStatementOf =
  | { readonly kind: 'statement'; readonly statementKind: ForkStatementKind; readonly sql: string }
  | { readonly kind: 'unreadable'; readonly cause: string }
  | { readonly kind: 'none' }

const NONE: TapStatementOf = Object.freeze({ kind: 'none' })

/** The statement one decoded SQL-protocol event carries (`none`: a session event or a non-SQL protocol). */
function statementOf(event: DbWireEvent): TapStatementOf {
  if (event.protocol === 'mongo' || event.protocol === 'redis') return NONE
  if ('kind' in event) return { kind: 'unreadable', cause: `db_tap_${event.kind}` }
  if (event.protocol === 'postgres') {
    if (event.message === 'query')
      return { kind: 'statement', statementKind: 'simple', sql: event.sql }
    if (event.message === 'parse')
      return { kind: 'statement', statementKind: 'prepare', sql: event.sql }
    return NONE
  }
  if (event.command === 'query')
    return { kind: 'statement', statementKind: 'simple', sql: event.sql }
  if (event.command === 'stmt_prepare')
    return { kind: 'statement', statementKind: 'prepare', sql: event.sql }
  if (event.command === 'query_with_attributes')
    return { kind: 'unreadable', cause: 'db_tap_query_attributes_unread' }
  return NONE
}

/** One open bracket: every statement observed from `open` until `close`. */
interface OpenBracket {
  readonly statements: ForkStatement[]
  records: number
  cause: string | null
}

/** Whether every tap stream feeding a log was decoded up to the fence (`undrained`: the bracket fails closed). */
export type TapDrain =
  | { readonly kind: 'drained' }
  | { readonly kind: 'undrained'; readonly cause: string }

/** Resolves once every statement the log's taps had handed the host before the call is observed. */
export type TapDrainFence = (signal: AbortSignal) => Promise<TapDrain>

/** One bracket of a tap statement log; `close` drains the log's taps, ends retention and returns what it saw. */
export interface LabTapStatementBracket {
  close(signal: AbortSignal): Promise<ForkStatementRead>
}

/**
 * The open brackets of one statement log: every statement or unread observation is kept in each open bracket, and a
 * bracket closes only after the log's {@link TapDrainFence} settled. Nothing is retained while none is open.
 */
export class StatementBrackets {
  readonly #open = new Set<OpenBracket>()
  readonly #fence: TapDrainFence

  constructor(fence: TapDrainFence) {
    this.#fence = fence
  }

  get idle(): boolean {
    return this.#open.size === 0
  }

  statement(statement: Omit<ForkStatement, 'record' | 'at'>): void {
    for (const bracket of this.#open)
      bracket.statements.push({ ...statement, record: bracket.records++, at: '' })
  }

  /** An observation the host could not read: every open bracket reads back `truncated` with its first cause. */
  unread(cause: string): void {
    for (const bracket of this.#open) {
      bracket.records += 1
      bracket.cause ??= cause
    }
  }

  open(): LabTapStatementBracket {
    const bracket: OpenBracket = { statements: [], records: 0, cause: null }
    this.#open.add(bracket)
    let read: Promise<ForkStatementRead> | null = null
    const settle = async (signal: AbortSignal): Promise<ForkStatementRead> => {
      const drain = await this.#fence(signal).finally(() => this.#open.delete(bracket))
      if (drain.kind === 'undrained') bracket.cause ??= drain.cause
      const { statements, records: cursor, cause } = bracket
      return cause === null
        ? { kind: 'complete', statements, cursor }
        : { kind: 'truncated', statements, cursor, cause }
    }
    return { close: signal => (read ??= settle(signal)) }
  }
}

/** One run's tap statements of one SQL dialect, retained only inside open brackets. */
export class LabTapStatementLog {
  readonly engine: TapStatementEngine
  readonly #brackets: StatementBrackets

  constructor(engine: TapStatementEngine, fence: TapDrainFence) {
    this.engine = engine
    this.#brackets = new StatementBrackets(fence)
  }

  /** Feed one decoded tap event of the run (any protocol; only this log's dialect is kept, and only while open). */
  observe(observed: DbWireObservation): void {
    if (this.#brackets.idle || observed.event.protocol !== this.engine) return
    const of = statementOf(observed.event)
    if (of.kind === 'none') return
    if (of.kind === 'unreadable') return this.#brackets.unread(of.cause)
    if (observed.peer.kind !== 'attested') return this.#brackets.unread('db_tap_peer_unattested')
    this.#brackets.statement({
      session: observed.connectionId,
      kind: of.statementKind,
      sql: of.sql,
    })
  }

  /** Start retaining this dialect's statements until the returned bracket closes. */
  open(): LabTapStatementBracket {
    return this.#brackets.open()
  }
}
