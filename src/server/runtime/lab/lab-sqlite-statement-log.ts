/**
 * The SQLite statements a run's live target containers prepared (`layer: runtime`), as the host `kovo-sensor-bpf` uprobe on
 * `sqlite3_prepare_v2` / `_v3` saw them: SQLite has no server log and no wire to tap. Read in the same bracketed shape as
 * the DB taps' log (`lab-tap-statement-log.ts`): retained only while a bracket is open, closed after the kernel ring
 * drained. A bound value never rides the prepared text.
 *
 * Fail closed: a statement the sensor cut (`truncated`) or a gap in the sensor stream makes every open bracket `truncated`.
 */
import { StatementBrackets } from './lab-tap-statement-log.ts'
import type { LabTapStatementBracket, TapDrainFence } from './lab-tap-statement-log.ts'

export class LabSqliteStatementLog {
  readonly engine = 'sqlite'
  readonly #brackets: StatementBrackets
  #inUse = false

  constructor(fence: TapDrainFence) {
    this.#brackets = new StatementBrackets(fence)
  }

  /** Whether the target ever prepared a statement: a runtime may link SQLite in and never use it. */
  get inUse(): boolean {
    return this.#inUse
  }

  observe(prepared: {
    readonly cgroupId: string
    readonly sql: Buffer
    readonly truncated: boolean
  }): void {
    this.#inUse = true
    if (prepared.truncated) return this.#brackets.unread('sqlite_statement_truncated')
    this.#brackets.statement({
      session: prepared.cgroupId,
      kind: 'prepare',
      sql: prepared.sql.toString('utf8'),
    })
  }

  /** The sensor lost observations: any of them may have been the statement a probe caused. */
  gap(cause: string): void {
    this.#brackets.unread(cause)
  }

  open(): LabTapStatementBracket {
    return this.#brackets.open()
  }
}
