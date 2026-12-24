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
 */
import type { DbWireEvent } from './lab-db-wire-codecs.ts'
import type { DbWireObservation } from './lab-db-wire-ast.ts'
import type {
  ForkStatement,
  ForkStatementKind,
  ForkStatementRead,
} from './lab-fork-statement-journal.ts'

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

/** One bracket of a tap statement log; `close` ends retention and returns what the bracket saw. */
export interface LabTapStatementBracket {
  close(): ForkStatementRead
}

/** One run's tap statements of one SQL dialect, retained only inside open brackets. */
export class LabTapStatementLog {
  readonly engine: TapStatementEngine
  readonly #open = new Set<OpenBracket>()

  constructor(engine: TapStatementEngine) {
    this.engine = engine
  }

  /** Feed one decoded tap event of the run (any protocol; only this log's dialect is kept, and only while open). */
  observe(observed: DbWireObservation): void {
    if (this.#open.size === 0 || observed.event.protocol !== this.engine) return
    const of = statementOf(observed.event)
    if (of.kind === 'none') return
    for (const bracket of this.#open) {
      const record = bracket.records
      bracket.records += 1
      if (of.kind === 'unreadable') bracket.cause ??= of.cause
      else if (observed.peer.kind !== 'attested') bracket.cause ??= 'db_tap_peer_unattested'
      else
        bracket.statements.push({
          record,
          session: observed.connectionId,
          at: '',
          kind: of.statementKind,
          sql: of.sql,
        })
    }
  }

  /** Start retaining this dialect's statements until the returned bracket closes. */
  open(): LabTapStatementBracket {
    const bracket: OpenBracket = { statements: [], records: 0, cause: null }
    this.#open.add(bracket)
    let read: ForkStatementRead | null = null
    return {
      close: () => {
        this.#open.delete(bracket)
        const { statements, records: cursor, cause } = bracket
        read ??=
          cause === null
            ? { kind: 'complete', statements, cursor }
            : { kind: 'truncated', statements, cursor, cause }
        return read
      },
    }
  }
}
