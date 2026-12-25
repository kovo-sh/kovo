/**
 * An in-process stand-in for the in-container `sqlite3` CLI behind a `DbPlantExecutor` test shim.
 *
 * The SQLite client ladder (`src/server/runtime/lab/db-plant-sqlite-client.ts`) probes `sqlite3 -version`,
 * `python3 -I -c ...`, `node -e ...` and a helper-container STAT script whenever a fast-path exec fails. A shim that
 * opens `argv.at(-2)` blindly as a database turns those argv words (`sqlite3`, `-c`, `-e`, the STAT script) into
 * zero-byte files in the test's cwd (the worktree root). This helper answers the `-version` probe, refuses every
 * non-`sqlite3` rung, and opens only a database file under the test's own `labDir`.
 */
import { resolve, sep } from 'node:path'
import { DatabaseSync } from 'node:sqlite'

/** The one-column rows of `sql` as every SQLite client prints them: a line per row, nothing for none. */
export const printedRows = (db: DatabaseSync, sql: string): string =>
  db
    .prepare(sql)
    .all()
    .map(row => `${String(Object.values(row)[0] ?? '')}\n`)
    .join('')

/** The version an in-container `sqlite3 -version` probe prints. */
const SQLITE3_VERSION = '3.46.1 2024-08-13'

/**
 * Runs `argv` (a `docker exec <container> sqlite3 ... <file> <sql>` engine argv) as the `sqlite3` CLI would:
 * `run(db, sql)` against `<file>` (read-only under `-readonly`). Throws, like an absent client, for any other rung
 * and for a file outside `labDir`.
 */
export function runFakeSqlite3Cli(
  argv: readonly string[],
  labDir: string,
  run: (db: DatabaseSync, sql: string) => string,
): string {
  if (argv[0] !== 'exec' || argv[2] !== 'sqlite3')
    throw new Error(`fake sqlite3 cli: no such client: ${argv.slice(0, 3).join(' ')}`)
  if (argv[3] === '-version' && argv.length === 4) return SQLITE3_VERSION
  const file = argv.at(-2) ?? ''
  if (!resolve(file).startsWith(resolve(labDir) + sep))
    throw new Error(`fake sqlite3 cli: database ${JSON.stringify(file)} is outside the lab dir`)
  const db = new DatabaseSync(file, { readOnly: argv.includes('-readonly') })
  try {
    return run(db, argv.at(-1) ?? '')
  } finally {
    db.close()
  }
}
