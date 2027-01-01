/**
 * The rows of one rarely written table, read from SQLite again only after something may have changed them.
 *
 * Held rows are reused only while both hold: this connection has not written the table (its repository calls
 * `invalidate()` on every write), and `PRAGMA data_version` is the same, which SQLite raises when any other connection
 * commits, in this process or another. Inside a transaction nothing is held or reused: a rollback takes its rows back.
 */
import type { DatabaseSync, StatementSync } from 'node:sqlite'
import type { StoreDb } from '../store-session-types.ts'

/** The owning store: `db` is compared on every read, so a replaced handle never serves the rows of the former one. */
export interface RowsSource {
  readonly db: StoreDb
  readonly client: DatabaseSync
}

interface HeldRows<Row> {
  readonly db: StoreDb
  readonly dataVersion: number
  readonly rows: readonly Row[]
}

export class WriteInvalidatedRows<Row extends object> {
  private readonly source: RowsSource
  private readonly load: () => Row[]
  private versionQuery: StatementSync | null = null
  private held: HeldRows<Row> | null = null

  constructor(source: RowsSource, load: () => Row[]) {
    this.source = source
    this.load = load
  }

  /** The current rows, as copies the caller may change. */
  read(): Row[] {
    const { db, client } = this.source
    if (client.isTransaction) return this.load()
    // The version is read before the rows: a commit in between makes the next read load again, never keep old rows.
    const dataVersion = this.dataVersion(client)
    if (this.held?.db !== db || this.held.dataVersion !== dataVersion)
      this.held = { db, dataVersion, rows: this.load() }
    return this.held.rows.map(row => ({ ...row }))
  }

  invalidate(): void {
    this.held = null
  }

  private dataVersion(client: DatabaseSync): number {
    this.versionQuery ??= client.prepare('PRAGMA data_version')
    return Number(this.versionQuery.get()?.['data_version'])
  }
}
