/**
 * The rows of one rarely written table, read from SQLite again only after something may have changed them.
 *
 * SQLite itself reports each change, so no writer has to remember to. A write on this connection, through any query, fires
 * temporary triggers on the table, which drop the held rows. A commit of any other connection, in this process or
 * another, raises `PRAGMA data_version`. Inside a transaction nothing is held or reused: a rollback takes its rows back.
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
  private readonly table: 'model_profiles' | 'model_providers'
  private readonly load: () => Row[]
  private versionQuery: StatementSync | null = null
  private held: HeldRows<Row> | null = null

  constructor(
    source: RowsSource,
    table: 'model_profiles' | 'model_providers',
    load: () => Row[],
  ) {
    this.source = source
    this.table = table
    this.load = load
  }

  /** The current rows, as copies the caller may change. */
  read(): Row[] {
    const { db, client } = this.source
    if (client.isTransaction) return this.load()
    this.versionQuery ??= this.watch(client)
    // The version is read before the rows: a commit in between makes the next read load again, never keep old rows.
    const dataVersion = Number(this.versionQuery.get()?.['data_version'])
    if (this.held?.db !== db || this.held.dataVersion !== dataVersion)
      this.held = { db, dataVersion, rows: this.load() }
    return this.held.rows.map(row => ({ ...row }))
  }

  /** Temporary triggers belong to this connection alone: the database file never holds them. */
  private watch(client: DatabaseSync): StatementSync {
    const { table } = this
    client.function(`kovo_wrote_${table}`, () => {
      this.held = null
      return null
    })
    for (const write of ['INSERT', 'UPDATE', 'DELETE'])
      client.exec(
        `CREATE TEMP TRIGGER IF NOT EXISTS kovo_${table}_${write.toLowerCase()} AFTER ${write} ON main.${table}
         BEGIN SELECT kovo_wrote_${table}(); END`,
      )
    return client.prepare('PRAGMA data_version')
  }
}
