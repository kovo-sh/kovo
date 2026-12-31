/**
 * The way back from an update. An older Kovo cannot open a database whose form (`PRAGMA user_version`) a newer one
 * changed, so the server keeps the database as it was before:
 *
 * - {@link changeStoreForm} saves a whole copy beside the database, then changes the form in one transaction. After a crash
 *   the database has the old form or the new one, never one in between.
 * - {@link lookAtStore} says what a start would meet, and changes nothing.
 * - {@link goBack} puts the copy in the place of the database and keeps the newer one beside it.
 *
 * `kovo up` and `kovo upgrade` run this file in the server image (`packages/cli/src/stack-back.mjs`), with `look` or
 * `back`; it prints one line of JSON. SQLite's own number decides everywhere, in the copy too: never a version of Kovo.
 */
import {
  chmodSync,
  closeSync,
  existsSync,
  fsyncSync,
  linkSync,
  openSync,
  readdirSync,
  renameSync,
  rmSync,
  statfsSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { basename, dirname, join } from 'node:path'
import type { DatabaseSync } from 'node:sqlite'
import { openReadOnlySqlite } from './sqlite-read-only.ts'
import { acquireProcessLock, releaseProcessLock } from './store-facade-open.ts'
import {
  dataDirectory,
  type MigrationRunReport,
  type MigrationStep,
  openSqliteDatabase,
  runSqliteMigrations,
  safeFileSize,
  SchemaDowngradeError,
  STORE_SCHEMA_VERSION,
  withBusyRetry,
} from './store-session.ts'

const STORE_FILE = 'kovo.sqlite'
const SQLITE_FULL = 13

/** Free bytes for this user on the disk of `directory`. */
type FreeBytes = (directory: string) => number

export interface StoreCopy {
  readonly form: number
  readonly file: string
  /** When it was made, in milliseconds since 1970. */
  readonly madeAt: number
}

/** `refusal`: the sentence with which a server of this version would refuse to start on the database; null when it opens it. */
export type StoreLook =
  | { readonly kind: 'none' }
  | {
      readonly kind: 'database'
      readonly form: number
      readonly copy: StoreCopy | null
      readonly refusal: string | null
    }

export type StoreBack =
  | { readonly kind: 'back'; readonly form: number; readonly kept: string }
  | { readonly kind: 'nothing_to_put_back' }

const inUnits = (bytes: number): string =>
  bytes >= 1e9 ? `${(bytes / 1e9).toFixed(1)} GB` : `${Math.ceil(bytes / 1e6)} MB`

/** There is no room for the copy, so the database was left as it is. */
class NoRoomForCopyError extends Error {
  readonly code = 'NO_ROOM_FOR_COPY'

  constructor(needed: number, free: number) {
    super(
      `Kovo left its database as it is, because the copy it saves before an update changes the database needs ` +
        `${inUnits(needed)}, and ${inUnits(needed - free)} of that is missing on the disk with Kovo's data.`,
    )
    this.name = 'NoRoomForCopyError'
  }
}

const freeBytesOf: FreeBytes = directory => {
  const { bavail, bsize } = statfsSync(directory)
  return bavail * bsize
}

const pragma = (
  client: DatabaseSync,
  name: 'user_version' | 'page_count' | 'freelist_count' | 'page_size',
): number => Number(client.prepare(`PRAGMA ${name}`).get()?.[name])

const hasContent = (client: DatabaseSync): boolean =>
  client.prepare('SELECT 1 FROM sqlite_master').get() !== undefined

const partialOf = (path: string): string => `${path}.copy-partial`

const copySize = (client: DatabaseSync): number =>
  (pragma(client, 'page_count') - pragma(client, 'freelist_count')) * pragma(client, 'page_size')

/** The refusal of a copy that does not fit; null when it does. What a stopped copy left counts as free: the next one replaces it. */
function noRoom(
  client: DatabaseSync,
  path: string,
  freeBytes: FreeBytes,
): NoRoomForCopyError | null {
  const needed = copySize(client)
  const free = freeBytes(dirname(path)) + safeFileSize(partialOf(path))
  return free < needed ? new NoRoomForCopyError(needed, free) : null
}

/** Make a finished write or rename last through a power cut. */
function sync(path: string): void {
  const fd = openSync(path, 'r')
  try {
    fsyncSync(fd)
  } finally {
    closeSync(fd)
  }
}

const copyNames = (path: string): string[] => {
  const prefix = `${basename(path)}.form-`
  return readdirSync(dirname(path)).filter(
    name => name.startsWith(prefix) && Number.isInteger(Number(name.slice(prefix.length))),
  )
}

function readForm(path: string): number {
  const client = openReadOnlySqlite(path)
  try {
    return pragma(client, 'user_version')
  } finally {
    client.close()
  }
}

/** The copy that is kept. Two are there only after a crash between the new one and the removal of the old. */
function keptCopy(path: string): StoreCopy | null {
  const [newest] = copyNames(path)
    .map(file => ({ file, madeAt: statSync(join(dirname(path), file)).mtimeMs }))
    .toSorted((a, b) => b.madeAt - a.madeAt)
  return newest === undefined
    ? null
    : { ...newest, form: readForm(join(dirname(path), newest.file)) }
}

function saveCopy(client: DatabaseSync, path: string, form: number, freeBytes: FreeBytes): void {
  const refusal = noRoom(client, path, freeBytes)
  if (refusal !== null) throw refusal
  const partial = partialOf(path)
  rmSync(partial, { force: true })
  // SQLite writes into an empty file that is there, so the rights are right from the first byte.
  const mode = statSync(path).mode & 0o777
  writeFileSync(partial, '', { flag: 'wx', mode })
  chmodSync(partial, mode)
  try {
    client.prepare('VACUUM INTO ?').run(partial)
  } catch (error) {
    const full = (error as { errcode?: number }).errcode === SQLITE_FULL
    const written = safeFileSize(partial)
    rmSync(partial, { force: true })
    if (!full) throw error
    throw new NoRoomForCopyError(copySize(client), written)
  }
  sync(partial)
  const copy = `${path}.form-${form}`
  renameSync(partial, copy)
  sync(dirname(path))
  for (const name of copyNames(path)) if (name !== basename(copy)) rmSync(join(dirname(path), name))
}

/**
 * Bring the open database at `path` to the form of `steps`, all of them or none. One with content is copied first; when that
 * cannot be done, this throws and nothing has changed.
 */
export function changeStoreForm(
  client: DatabaseSync,
  path: string,
  steps: readonly MigrationStep[],
  freeBytes: FreeBytes = freeBytesOf,
): MigrationRunReport {
  const form = pragma(client, 'user_version')
  if (form >= (steps.at(-1)?.version ?? 0)) return runSqliteMigrations(client, steps)
  if (hasContent(client)) saveCopy(client, path, form, freeBytes)
  withBusyRetry(() => client.exec('BEGIN EXCLUSIVE'))
  try {
    const report = runSqliteMigrations(client, steps)
    withBusyRetry(() => client.exec('COMMIT'))
    return report
  } catch (error) {
    // A full disk can have ended the transaction already.
    if (client.isTransaction) client.exec('ROLLBACK')
    throw error
  }
}

/** What a server that reads forms up to `reads` meets in `directory`. A server may be using the database. */
export function lookAtStore(
  directory: string,
  reads: number = STORE_SCHEMA_VERSION,
  freeBytes: FreeBytes = freeBytesOf,
): StoreLook {
  const path = join(directory, STORE_FILE)
  if (!existsSync(path)) return { kind: 'none' }
  const client = openReadOnlySqlite(path)
  try {
    if (!hasContent(client)) return { kind: 'none' }
    const form = pragma(client, 'user_version')
    const refusal =
      form > reads
        ? new SchemaDowngradeError(form, reads)
        : form < reads
          ? noRoom(client, path, freeBytes)
          : null
    return { kind: 'database', form, copy: keptCopy(path), refusal: refusal?.message ?? null }
  } finally {
    client.close()
  }
}

/** Everything of the database in its one file, without `-wal` and `-shm`. SQLite would replay a log that stays onto the copy. */
function settle(path: string): number {
  const client = openSqliteDatabase(path)
  let form: number
  try {
    form = pragma(client, 'user_version')
    client.exec('PRAGMA wal_checkpoint(TRUNCATE)')
  } finally {
    client.close()
  }
  if (existsSync(`${path}-wal`)) throw new Error('Something still uses the database of Kovo.')
  return form
}

/**
 * Put the copy in the place of the database, which stays beside it. Only a copy of an older form: with the same form the
 * change never came about, and the database has what was done since. No moment is without a database at `path`.
 */
export function goBack(directory: string): StoreBack {
  const path = join(directory, STORE_FILE)
  const lock = acquireProcessLock(directory)
  try {
    const copy = existsSync(path) ? keptCopy(path) : null
    if (copy === null || copy.form >= readForm(path)) return { kind: 'nothing_to_put_back' }
    const form = settle(path)
    const at = new Date().toISOString().replaceAll(':', '-')
    const kept = `${STORE_FILE}.newer-form-${form}.${at}`
    linkSync(path, join(directory, kept))
    renameSync(join(directory, copy.file), path)
    sync(directory)
    return { kind: 'back', form: copy.form, kept }
  } finally {
    releaseProcessLock(lock)
  }
}

/** What this file answers to the CLI; an error without its stack. */
function answer(
  action: string | undefined,
): StoreLook | StoreBack | { kind: 'failed'; reason: string } {
  try {
    return action === 'back' ? goBack(dataDirectory()) : lookAtStore(dataDirectory())
  } catch (error) {
    return { kind: 'failed', reason: error instanceof Error ? error.message : String(error) }
  }
}

if (import.meta.main) console.log(JSON.stringify(answer(process.argv[2])))
