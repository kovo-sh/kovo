/**
 * The SQLite statements a run's live target containers prepared (`layer: runtime`), as the host `kovo-sensor-bpf` uprobe on
 * `sqlite3_prepare_v2` / `_v3` saw them: SQLite has no server log and no wire to tap. Read in the same bracketed shape as
 * the DB taps' log (`lab-tap-statement-log.ts`): retained only while a bracket is open, closed after the kernel ring
 * drained. A bound value never rides the prepared text.
 *
 * Coverage: a uprobe sees only the SQLite library it is attached on, and a target may map another one at any time. A bracket
 * opens once every library mapped by then is hooked, and closes on a second look: one first hooked while it was open is a
 * gap ({@link LabSqliteStatementLog.gap}), since it may have prepared a statement unseen.
 *
 * Fail closed: a statement the sensor cut (`truncated`) or a gap in the sensor stream makes every open bracket `truncated`.
 */
import { StatementBrackets } from './lab-tap-statement-log.ts'
import type { LabTapStatementBracket, TapDrainFence } from './lab-tap-statement-log.ts'

export class LabSqliteStatementLog {
  readonly engine = 'sqlite'
  readonly #brackets: StatementBrackets
  #inUse = false

  readonly #cover: TapDrainFence

  /** `cover` hooks every SQLite library the target maps at the call (`undrained`: one may be left unhooked). */
  constructor(fence: TapDrainFence, cover: TapDrainFence) {
    this.#cover = cover
    this.#brackets = new StatementBrackets(async signal => {
      const drain = await fence(signal)
      return drain.kind === 'drained' ? cover(signal) : drain
    })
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

  /** Hook what the target mapped so far, then retain; a library still unhooked is caught again at `close`. */
  async open(signal: AbortSignal): Promise<LabTapStatementBracket> {
    await this.#cover(signal)
    return this.#brackets.open()
  }
}
