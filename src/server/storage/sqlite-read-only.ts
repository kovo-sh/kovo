/**
 * The one read-only SQLite open used by the forensics readers (the `session-query` core and `Store({ readOnly: true })`).
 */
import { existsSync } from 'node:fs'
import { DatabaseSync } from 'node:sqlite'
import { pathToFileURL } from 'node:url'

/**
 * Open a SQLite file strictly read-only, without creating `-wal` / `-shm` sidecars or touching its mtime.
 *
 * A plain read-only open of a WAL-mode file creates and leaves both sidecars behind. When neither exists, no writer
 * holds the file and no un-checkpointed frame exists, so it opens `immutable=1` (no locks, no sidecars). When a
 * sidecar exists a writer may be live: it opens a normal read-only connection over the existing WAL.
 */
export function openReadOnlySqlite(path: string): DatabaseSync {
  if (existsSync(`${path}-wal`) || existsSync(`${path}-shm`))
    return new DatabaseSync(path, { readOnly: true })
  const url = pathToFileURL(path)
  url.searchParams.set('mode', 'ro')
  url.searchParams.set('immutable', '1')
  return new DatabaseSync(url, { readOnly: true })
}
