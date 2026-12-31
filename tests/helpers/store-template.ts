/**
 * Per-process primed SQLite store template (`openPrimedStore`).
 *
 * A fresh `new Store(dir)` runs every DDL migration (~20 ms). The template is one fully migrated, empty
 * `kovo.sqlite` built ONCE per test process by the real `Store` constructor; each test copies it into its own data
 * dir (`copyFileSync`) and opens it with the normal `Store` constructor, whose migration runner is then a no-op and
 * whose `Store.verifySchema` still fails closed on drift. The template's workspace row is dropped so every primed
 * store mints its own workspace id exactly like a fresh one. Parity (`PRAGMA user_version` + full `sqlite_master`
 * dump) with `new Store(freshDir)` is pinned by `tests/git-and-store-fixture-templates.test.ts`.
 */
import { copyFileSync, existsSync, mkdirSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { Store, type StoreOptions } from '../../src/server/store.ts'
import { storeScratchDir } from './store-scratch-root.ts'

/** Store options a primed open supports: FTS mode / sizing shape the schema, so those keep the fresh path. */
export type PrimedStoreOptions = Omit<
  StoreOptions,
  'ftsMode' | 'forceFullFts' | 'maxFullFtsDbBytes'
> & {
  autoRecover?: boolean
}

export const STORE_DB_FILE = 'kovo.sqlite'

/**
 * The process's template and the dir it lives in. A warm fast-test process runs files in turn, each under its own
 * `TMPDIR` sandbox that the pool removes after the file, so a template built under an earlier file's sandbox is gone
 * by the next file and is rebuilt under the current one.
 */
let template: { readonly dir: string; readonly path: string } | null = null

/** Highest migration version the current `Store` schema reaches (what `PRAGMA user_version` must equal). */
export function latestStoreSchemaVersion(): number {
  return Math.max(...Store.migrations.map(step => step.version))
}

export function readUserVersion(db: DatabaseSync): number {
  const row = db.prepare('PRAGMA user_version').get() as { user_version: number }
  return row.user_version
}

/** Build (once per process) and return the path of the pre-migrated, workspace-free template database. */
export function primedStoreTemplatePath(): string {
  if (template !== null && existsSync(template.path)) return template.path
  // RAM-backed: a fresh `Store` syncs every migration, ~130 ms there against 450-820 ms on a loaded disk.
  const dir = storeScratchDir('kovo-store-tpl-')
  if (template === null) process.once('exit', removeTemplate)
  else removeTemplate()
  const dataDir = join(dir, 'data')
  new Store(dataDir, { autoRecover: false }).close()
  const path = join(dataDir, STORE_DB_FILE)
  const raw = new DatabaseSync(path)
  try {
    raw.exec('DELETE FROM workspaces')
    raw.exec('PRAGMA wal_checkpoint(TRUNCATE)')
    const version = readUserVersion(raw)
    if (version !== latestStoreSchemaVersion()) {
      throw new Error(
        `primed store template user_version ${version} != ${latestStoreSchemaVersion()}`,
      )
    }
    Store.verifySchema(raw)
  } finally {
    raw.close()
  }
  template = { dir, path }
  return path
}

function removeTemplate(): void {
  if (template !== null) rmSync(template.dir, { recursive: true, force: true })
}

/**
 * Open a `Store` on a FRESH data dir from the primed template. Fails closed when `dir` already holds a database
 * (re-opening an existing data dir must use `new Store(dir)` so its real contents are migrated, not replaced).
 */
export function openPrimedStore(dir: string, options: PrimedStoreOptions = {}): Store {
  const target = join(dir, STORE_DB_FILE)
  if (existsSync(target)) throw new Error(`openPrimedStore: ${target} already exists`)
  const source = primedStoreTemplatePath()
  mkdirSync(dir, { recursive: true, mode: 0o700 })
  copyFileSync(source, target)
  return new Store(dir, options)
}
