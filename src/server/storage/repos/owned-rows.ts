/**
 * The SQL of `interlock/owner.ts`: some columns of one table that only `write` may change. SQLite itself refuses every other
 * statement of this connection, through temporary triggers, which the database file never holds.
 */
import type { DatabaseSync } from 'node:sqlite'

export type Value = string | number | null
export type Row = Readonly<Record<string, unknown>>
/** A name that stands in the code. A `string` that was read or built at run time has no such type, so it never gets into SQL. */
export type Name<T extends string> = string extends T ? never : T
export type Names<C extends readonly string[]> = C & { readonly [K in keyof C]: Name<C[K]> }

export function ownedRows<const T extends string, const C extends readonly string[]>(
  client: DatabaseSync,
  table: Name<T>,
  columns: Names<C>,
) {
  const may = `${table}_permit`
  const all = (row: 'OLD' | 'NEW'): string => columns.map(c => `${row}.${c}`).join(', ')
  /** The row that `write` is storing right now. */
  let permit: string | null = null
  return {
    read: (id: string): Row | undefined =>
      client.prepare(`SELECT ${columns.join(', ')} FROM ${table} WHERE id = ?`).get(id),
    ids: (): string[] =>
      client
        .prepare(`SELECT id FROM ${table}`)
        .all()
        .map(row => String(row['id'])),
    write: (id: string, values: readonly Value[]): void => {
      permit = JSON.stringify([id, ...values])
      try {
        const set = columns.map(c => `${c} = ?`).join(', ')
        const updated = client.prepare(`UPDATE ${table} SET ${set} WHERE id = ?`).run(...values, id)
        if (Number(updated.changes) > 0) return
        const marks = columns.map(() => '?').join(', ')
        client
          .prepare(`INSERT INTO ${table}(${columns.join(', ')}, id) VALUES (${marks}, ?)`)
          .run(...values, id)
      } finally {
        permit = null
      }
    },
    /** From here on other code can only add a row with the `born` values, and delete one that is `deletable`. */
    guard: (born: readonly (readonly Value[])[], deletable: (row: Row) => boolean): void => {
      const refuse = `BEGIN SELECT RAISE(ABORT, '${table}: only the owner of this state may write it'); END;`
      const changed = ['id', ...columns].map(c => `OLD.${c} IS NOT NEW.${c}`).join(' OR ')
      // The triggers come first: a second owner fails on them, before it could replace the functions of the first one.
      client.exec(`CREATE TEMP TRIGGER ${table}_owned_update BEFORE UPDATE ON main.${table}
          WHEN (${changed}) AND ${may}(NEW.id, ${all('NEW')}) IS NOT 1 ${refuse}
        CREATE TEMP TRIGGER ${table}_owned_insert BEFORE INSERT ON main.${table}
          WHEN ${may}(NEW.id, ${all('NEW')}) IS NOT 1 AND ${may}_born(${all('NEW')}) IS NOT 1 ${refuse}
        CREATE TEMP TRIGGER ${table}_owned_delete BEFORE DELETE ON main.${table}
          WHEN ${may}_delete(${all('OLD')}) IS NOT 1 ${refuse}`)
      client.function(may, { varargs: true }, (...row) => (permit === JSON.stringify(row) ? 1 : 0))
      const newRows = new Set(born.map(values => JSON.stringify(values)))
      client.function(`${may}_born`, { varargs: true }, (...row) =>
        newRows.has(JSON.stringify(row)) ? 1 : 0,
      )
      client.function(`${may}_delete`, { varargs: true }, (...row) =>
        deletable(Object.fromEntries(columns.map((c, i) => [c, row[i]]))) ? 1 : 0,
      )
    },
  }
}
