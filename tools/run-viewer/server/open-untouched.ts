/**
 * Opens a run's SQLite file without changing anything in its folder, not even the `-shm` file beside it.
 *
 * A plain read-only open of a database with `-wal` / `-shm` files still rewrites `-shm`. Asking SQLite for a read-only
 * `-shm` avoids that, and it can read a live writer's changes this way. The odd leftovers it cannot open like that (one
 * side file without the other, an unfinished rollback) are read from a private copy instead.
 */
import { existsSync, mkdtempSync, rmSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { pathToFileURL } from 'node:url'
import { openReadOnlySqlite } from '../../../src/server/storage/sqlite-read-only.ts'
import { snapshotSqlite } from '../collect/redact-copy.ts'

export interface UntouchedDb {
  readonly db: DatabaseSync
  [Symbol.dispose](): void
}

const closing = (db: DatabaseSync, after: () => void): UntouchedDb => ({
  db,
  [Symbol.dispose]() {
    try {
      db.close()
    } finally {
      after()
    }
  },
})

/** Null: SQLite cannot read these side files without writing to them. */
function openLive(path: string): DatabaseSync | null {
  const url = pathToFileURL(path)
  url.searchParams.set('mode', 'ro')
  url.searchParams.set('readonly_shm', '1')
  let db: DatabaseSync | undefined
  try {
    db = new DatabaseSync(url, { readOnly: true })
    db.prepare('SELECT count(*) FROM sqlite_master').get()
    return db
  } catch {
    db?.close() // the copy below reports what is wrong, if anything is
    return null
  }
}

/** `workRoot`: where a private copy may go; never inside a run folder. */
export function openUntouched(path: string, workRoot: string): UntouchedDb {
  const [wal, shm, journal] = ['-wal', '-shm', '-journal'].map(part => existsSync(path + part))
  if (!wal && !shm && !journal) return closing(openReadOnlySqlite(path), () => {})
  const live = wal && shm ? openLive(path) : null
  if (live) return closing(live, () => {})
  const work = mkdtempSync(join(workRoot, 'copy-'))
  const discard = () => rmSync(work, { recursive: true, force: true })
  try {
    const copy = join(work, 'copy.sqlite')
    snapshotSqlite(path, copy)
    return closing(openReadOnlySqlite(copy), discard)
  } catch (error) {
    discard()
    throw error
  }
}

/** Changes whenever the database or its unmerged changes do. */
export function databaseStamp(path: string): string {
  return ['', '-wal', '-journal']
    .map(part => {
      const stat = statSync(path + part, { throwIfNoEntry: false })
      return stat ? `${stat.ino}:${stat.size}:${stat.mtimeMs}` : 'absent'
    })
    .join(' ')
}
