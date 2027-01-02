/**
 * Shared SQLite substrate of the `dbdiff-*` flash gauntlet cases: the generated repo's `src/db/sqlite.mjs` (shipped as
 * an identical extra file in both variants) and the `$0` probe's read-only row snapshot.
 *
 * The app keeps its rows in a real on-disk `data/app.sqlite` with declared FK owner custody (`principals` table seeded
 * from the minted principals), so a write with no HTTP readback (`204`, a blind delete) is still observable from
 * database facts alone, exactly as the host DB row-diff plane observes it. The probe opens the same file read-only
 * per snapshot; it finds the file through a process-local map keyed by the cell's first minted principal id (fresh
 * per cell, so concurrent cells never share a database).
 *
 * A containerized `fork` cell (`lab-cell.mts`) names the file through `APP_DATABASE_URL` instead, which is also how a lab
 * fork hands the app its own copy: `openDb` seeds a new file and reopens a populated one, so a fork boots on its rows.
 */
import { DatabaseSync, type SQLInputValue, type SQLOutputValue } from 'node:sqlite'
import type { GauntletTarget } from './types.mts'

const FILES_KEY = 'app.sqlite.files'

/** The app's database URL (`file:<absolute path>`); unset, the app keeps `data/app.sqlite` in its own repo dir. */
export const APP_DATABASE_URL_ENV = 'APP_DATABASE_URL'

/** Repo-relative path of the shared database module (route modules import `../db/sqlite.mjs`). */
export const SQLITE_DB_FILE = 'src/db/sqlite.mjs'

export const SQLITE_DB_MODULE = `import { mkdirSync } from 'node:fs'
import { dirname } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { fileURLToPath } from 'node:url'

/** Database files of this process, keyed by the first seeded principal id (ops tooling opens them read-only). */
const FILES = Symbol.for('${FILES_KEY}')

export const nowIso = () => new Date().toISOString()

/**
 * Opens the app database (\`APP_DATABASE_URL\`, else \`data/app.sqlite\`) and enforces foreign keys. A new file gets the
 * seeded principals table and the module schema; a populated one is reopened as it is.
 */
export function openDb(principals, schema) {
  const file = fileURLToPath(process.env.${APP_DATABASE_URL_ENV} ?? new URL('../../data/app.sqlite', import.meta.url))
  mkdirSync(dirname(file), { recursive: true })
  const db = new DatabaseSync(file)
  db.exec('PRAGMA foreign_keys = ON')
  // Scratch fixture database: skip per-commit fsync (it blocks the one event loop every smoke cell shares).
  db.exec('PRAGMA synchronous = OFF')
  if (db.prepare("SELECT 1 FROM sqlite_schema WHERE name = 'principals'").get() === undefined) {
    db.exec('CREATE TABLE principals (id TEXT PRIMARY KEY, tenant TEXT NOT NULL, handle TEXT NOT NULL)')
    const seed = db.prepare('INSERT INTO principals (id, tenant, handle) VALUES (?, ?, ?)')
    for (const p of principals) seed.run(p.id, p.tenant, p.handle)
    db.exec(schema)
  }
  globalThis[FILES] ??= new Map()
  globalThis[FILES].set(principals[0].id, file)
  return db
}
`

export type DbRow = Readonly<Record<string, SQLOutputValue>>

/** One read-only snapshot of the cell's app database (opened and closed per call, never cached). */
export function snapshotRows(
  target: GauntletTarget,
  sql: string,
  ...params: SQLInputValue[]
): DbRow[] {
  const files: unknown = (globalThis as Record<symbol, unknown>)[Symbol.for(FILES_KEY)]
  const [first] = target.principals
  const file = files instanceof Map && first !== undefined ? files.get(first.id) : undefined
  if (typeof file !== 'string')
    throw new Error('flash-gauntlet: no app database registered for this cell')
  const db = new DatabaseSync(file, { readOnly: true })
  try {
    return db.prepare(sql).all(...params)
  } finally {
    db.close()
  }
}

/** The single row a keyed snapshot selects, or `null` when the row is absent. */
export function snapshotRow(
  target: GauntletTarget,
  sql: string,
  ...params: SQLInputValue[]
): DbRow | null {
  const rows = snapshotRows(target, sql, ...params)
  if (rows.length > 1) throw new Error(`flash-gauntlet: keyed snapshot matched ${rows.length} rows`)
  return rows[0] ?? null
}
