/**
 * A run's own test logins, found through its database whichever Kovo made it.
 *
 * Kovo's read-only `Store` refuses a database that lacks any column a newer Kovo added, wherever it is. This asks only for
 * what finding the logins takes, and refuses when any of that is missing: text cleaned with half the logins is not clean.
 */
import type { DatabaseSync } from 'node:sqlite'
import { getTableColumns } from 'drizzle-orm'
import { loadRunPersonaKeyring } from '../../../src/server/boundary/custody/vault.ts'
import type { PersonaRow } from '../../../src/server/core/ports/storage-boundary-ports.ts'
import { requireRedactionKeyring } from '../../../src/server/core/result/stage-result.ts'
import type { NamedSecret } from '../../../src/server/redact.ts'
import { personas } from '../../../src/server/storage/schema.ts'
import type { Store } from '../../../src/server/store.ts'

/** What Kovo's login loader reads of a run's database. A login column not named here may be missing. */
export const LOGIN_COLUMNS = {
  run_persona_keyring: ['run_id', 'persona_id'],
  personas: [
    ...['id', 'project_id', 'handle', 'role_label', 'origin_allowlist', 'auth_kind'],
    ...['header_name', 'login_config', 'credential_id', 'canary_markers'],
  ],
} as const
const NEEDED: ReadonlySet<string> = new Set(LOGIN_COLUMNS.personas)

/** Every login the run was ever allowed to use, in that order. */
export const loginIdsOf = (db: DatabaseSync, runId: string): string[] =>
  db
    .prepare('SELECT persona_id FROM run_persona_keyring WHERE run_id = ? ORDER BY rowid')
    .all(runId)
    .map(row => String(row.persona_id))

/** A column this run's Kovo did not have yet reads as null; one the logins cannot be found without throws. */
export function loginRowsOf(db: DatabaseSync, projectId: string): PersonaRow[] {
  const columns = Object.entries(getTableColumns(personas))
  const rows = db.prepare('SELECT * FROM personas WHERE project_id = ?').all(projectId)
  return rows.map(row => {
    const entries = columns.map(([field, column]) => {
      const value = row[column.name]
      if (value !== undefined && value !== null)
        return [field, column.mapFromDriverValue(value as never)]
      if (NEEDED.has(column.name) && (value === undefined || column.notNull))
        throw new Error(`The saved login lacks ${column.name}.`)
      return [field, null]
    })
    return Object.fromEntries(entries) as PersonaRow
  })
}

/** The logins themselves, from the logins folder in `dataDir`. Throws unless all of them can be loaded. */
export function loadRunLogins(
  db: DatabaseSync,
  dataDir: string,
  run: { readonly id: string; readonly projectId: string },
  reader: string,
): readonly NamedSecret[] {
  const store = {
    directory: dataDir,
    /** The login loader notes what it attached; nothing is recorded in a finished run. */
    event: () => {},
    /** A finished run sends nothing, so no rule of a lab about where a login may go is read. */
    project: () => ({ environment: 'not-read' }),
    boundaryRows: {
      runKeyringPersonaIds: () => loginIdsOf(db, run.id),
      listProjectPersonaRows: () => loginRowsOf(db, run.projectId),
    },
  }
  return requireRedactionKeyring([loadRunPersonaKeyring(store as unknown as Store, run)], reader)
}
