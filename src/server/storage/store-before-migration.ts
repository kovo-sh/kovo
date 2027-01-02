/**
 * The way back from an update. An older Kovo cannot open a database whose form (`PRAGMA user_version`) a newer one
 * changed, so the server keeps the database as it was before:
 *
 * - {@link changeStoreForm} saves a whole copy beside the database, then changes the form in one transaction. After a crash
 *   the database has the old form or the new one, never one in between.
 *   While it is at work it says so in the server's log ({@link StoreChange}): nobody can ask a server that is not healthy yet.
 * - {@link roomFor} is what a start needs of the disk. Only what surely does not fit is refused: the copy, and a finished change that
 *   does not fit into the database file. The most that a change may need is said once one may have failed on it.
 * - {@link lookAtStore} says what a start would meet, and changes nothing.
 * - {@link goBack} puts the copy in the place of the database and keeps the newer one beside it. The files beside the database have no
 *   copy: they get the form that an older Kovo reads (`files-for-older-kovo.ts`).
 *
 * No clock decides here, as one can be set back between two steps. The copies are in the order of their forms: before the form changes, the
 * one that the database has is saved, and each copy of a later form is removed ({@link removeOthers}). Every start that changes the form
 * does both, also when one before it was killed between the two. So of the copies of an older form than the database has, the one with the
 * latest form is from right before the last change. What came after a copy ({@link Since}) is what the database has and the copy has
 * not. So a copy goes only once work was saved after it: two updates in a row that never worked leave the way back to the version before
 * both.
 *
 * Only the copy that a way back would take is checked. A fault in an older one beside it is in nobody's way.
 *
 * `kovo up` and `kovo upgrade` run this file in the server image (`packages/cli/src/stack-back.mjs`), with `look` or
 * `back`; it prints one line of JSON. SQLite's own number decides everywhere, never a version of Kovo: a copy has it in its name, and only
 * one that has the same number inside is put back.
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
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { basename, dirname, join } from 'node:path'
import type { DatabaseSync } from 'node:sqlite'
import { kovoCredentialsDir } from '../core/config/kovo-paths.ts'
import { readCredentialKey } from '../core/fs/credential-file.ts'
import { isOk, tryResult } from '../core/fx/result.ts'
import { NoRoomForFilesError, readableForOlder } from './files-for-older-kovo.ts'
import { readStoreSetting, writeStoreSetting } from './repos/telemetry-settings.ts'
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
/** What SQLite's log adds to each page ("WAL-mode File Format", 1.2). */
const LOG_FRAME_HEADER_BYTES = 24
/** The index of the log (`-shm`) grows by one block for each so many pages; the first block also has its header (2.1 there). */
const INDEX_BLOCK = { bytes: 32_768, pages: 4096, headerPages: 34 } as const

/** The row of `store_settings` that counts how often a server began to listen with this database. */
const LISTENED = 'servers_listened'
/** An app and a scan stay; a plain action is forgotten after some days (`pruneOperations`). */
const WORK =
  'SELECT id FROM operations UNION ALL SELECT id FROM projects UNION ALL SELECT id FROM runs'

/** Free bytes for this user on the disk of `directory`. */
type FreeBytes = (directory: string) => number

/**
 * What came after a copy was made. `work`: an action of a user, an app or a scan was saved, so a server worked, and the copy does not
 * have that; `served`: a server listened, and no such work is there (Kovo forgets plain actions after a while); `nothing`: no server got
 * so far as to listen; `unknown`: the copy is damaged, so it is no way back.
 */
type Since = 'work' | 'served' | 'nothing' | 'unknown'

/**
 * Does a server with this database find the key of each AI model that is switched on, or, with none on, any key? `missing`: it needs one
 * again; `never`: nothing tells that Kovo ever got one; `unknown`: the database is damaged.
 */
type ModelKey = 'there' | 'missing' | 'never' | 'unknown'

/** `modelsWithKey`: the id of each AI model whose key a server with this database finds, also of one that is switched off. */
interface ModelKeys {
  readonly modelKey: ModelKey
  readonly modelsWithKey: readonly string[]
}

export interface StoreCopy extends ModelKeys {
  readonly form: number
  readonly file: string
  /** When it was made, in milliseconds since 1970: for the user to read, and nothing goes by it. */
  readonly madeAt: number
  readonly since: Since
}

/**
 * `copy`: the one from right before the database got its form, read through; `older`: the one before that.
 * `reads`: the form of this server's own, to which it changes an older one.
 * `refusal`: the sentence with which a server of this version would refuse to start on the database; null when it opens it.
 * `logFits`: false when the file has no room to grow by what is in SQLite's log, and then no version starts on it.
 */
interface StoreDatabase extends ModelKeys {
  readonly kind: 'database'
  readonly form: number
  readonly reads: number
  readonly copy: StoreCopy | null
  readonly older: StoreCopy | null
  readonly refusal: string | null
  readonly logFits: boolean
}

export type StoreLook = { readonly kind: 'none' } | StoreDatabase

export type StoreBack =
  | { readonly kind: 'back'; readonly form: number; readonly kept: string }
  | { readonly kind: 'nothing_to_put_back' }

/** Rounded up in the unit that is shown: who frees what is named has freed enough. */
const inUnits = (bytes: number): string =>
  bytes > 999e6 ? `${(Math.ceil(bytes / 1e8) / 10).toFixed(1)} GB` : `${Math.ceil(bytes / 1e6)} MB`

/**
 * An estimate for `work` bytes to write, of which `bytes` are named: rounded up to two digits, with a twentieth of the work for what
 * nobody can count before. That is what the update itself adds, SQLite's temporary files, the file system's own blocks, and what else
 * is written to the disk meanwhile. It only words a sentence; what is refused goes by the counted bytes.
 */
function about(bytes: number, work: number): string {
  const megabytes = Math.ceil((bytes + work / 20) / 1e6)
  const digit = 10 ** Math.max(0, String(megabytes).length - 2)
  const rounded = Math.ceil(megabytes / digit) * digit
  return rounded >= 1000 ? `about ${rounded / 1000} GB` : `about ${rounded} MB`
}

const ON_DISK = "missing on the disk with Kovo's data"

/** `whole`: all that is still to be written, of which `free` fits. */
const mayNeed = (what: string, whole: number, free: number): string =>
  `${what} may need ${about(whole, whole)}, and ${about(whole - free, whole)} of that is ${ON_DISK}.`

/** There is no room for the copy, so the database was left as it is. */
class NoRoomForCopyError extends Error {
  readonly code = 'NO_ROOM_FOR_COPY'

  constructor({ copy, change, free }: Room) {
    super(
      `Kovo left its database as it is, because the copy it saves before an update changes the database needs ` +
        `${inUnits(copy)}, and ${inUnits(copy - free)} of that is missing. ` +
        mayNeed('The whole update', copy + change, free),
    )
    this.name = 'NoRoomForCopyError'
  }
}

/**
 * The database is as it was before the change, and there is less room than the change may need. `met`: the change met the full disk;
 * `seen`: only the copy that is there tells of a change that did not come about, whose cause may have been another one.
 */
class NoRoomForChangeError extends Error {
  readonly code = 'NO_ROOM_FOR_CHANGE'

  constructor(how: 'met' | 'seen', { change, free }: Room, options?: ErrorOptions) {
    const what =
      how === 'met'
        ? "The disk with Kovo's data got full while an update changed the database, so Kovo put the database back as it was."
        : "Kovo's database is as it was before the update. The disk may be too full for that update."
    super(`${what} ${mayNeed('From here on the update', change, free)}`, options)
    this.name = 'NoRoomForChangeError'
  }
}

/**
 * SQLite's log does not fit into the database file, so the database cannot be written to. `update`: what a change of the form needs
 * after that; null when the database has its form already.
 */
class NoRoomForLogError extends Error {
  readonly code = 'NO_ROOM_FOR_LOG'

  constructor(missing: number, update: Room | null) {
    const whole =
      `Kovo's database is whole, but it has to grow by what is still in its log, ` +
      `and ${about(missing, missing)} for that is ${ON_DISK}.`
    const after =
      update === null
        ? ''
        : ` ${mayNeed('With the update that follows, it', missing + update.free + update.copy + update.change, update.free)}`
    super(`${whole}${after}`)
    this.name = 'NoRoomForLogError'
  }
}

/** The way back has no room for the files beside the database, and was given up before it changed one or the database. */
class NoRoomToGoBackError extends Error {
  override readonly name = 'NoRoomToGoBackError'

  constructor(cause: NoRoomForFilesError) {
    super(
      `The disk with Kovo's data is too full to go back: the version before reads some of the files beside the database ` +
        `only in its own form, and to write them in that needs ${about(cause.bytes, cause.bytes)} of free space. ` +
        'Nothing was changed: the database and the files are as before.',
      { cause },
    )
  }
}

/**
 * How far a change of the form is. `over`: it is done, or was given up. `packages/cli/src/server-refusal.mjs` reads the last one of the
 * server's start, so a server that was killed in the change needs no other word.
 */
type StoreChange =
  | { readonly stage: 'copy' | 'over' }
  | { readonly stage: 'change'; readonly step: number; readonly of: number }

/** One line on stderr. Node writes it before it goes on, also when the log is a pipe. */
const tell = (change: StoreChange): void =>
  console.error(JSON.stringify({ code: 'DATABASE_CHANGE', ...change }))

/** The steps that are still to come after `form`, each of which first says that it begins. */
const toldSteps = (steps: readonly MigrationStep[], form: number): MigrationStep[] =>
  steps
    .filter(({ version }) => version > form)
    .map((step, index, { length }) => ({
      ...step,
      up(context) {
        tell({ stage: 'change', step: index + 1, of: length })
        step.up(context)
      },
    }))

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

const copyOf = (path: string, form: number): string => `${path}.form-${form}`

/**
 * Has SQLite's log finished work that may not be in the database file? A change under way, or one that was cut off, does not count.
 * NOOP only reads, so a connection that cannot write may ask too, beside a server; `log` is -1 for one that uses no log. When SQLite is
 * too busy to say, the log counts as in use.
 *
 * SQLite is asked, because a plain `openSync` and `closeSync` of the database, its `-wal` or its `-shm` would drop every lock that this
 * process has on that file, also SQLite's own ("How To Corrupt An SQLite Database File", 2.2). Nothing here may do that.
 */
function hasLog(client: DatabaseSync): boolean {
  const answer = client.prepare('PRAGMA wal_checkpoint(NOOP)').get()
  return answer?.busy !== 0 || Number(answer.log) > 0
}

/**
 * Is the copy of this form the database as it is now? {@link saveCopy} marks both files with one time, and any later write takes the mark
 * off the database. Only whether the marks are the same counts, never which one is later.
 */
function isCopied(client: DatabaseSync, path: string, form: number): boolean {
  const copy = copyOf(path, form)
  return existsSync(copy) && !hasLog(client) && statSync(copy).mtimeMs === statSync(path).mtimeMs
}

/** What a start needs of the disk from here on, and what it has. */
interface Room {
  /** The copy; 0 when it is there already. */
  readonly copy: number
  /**
   * The most that the change needs beside the copy. A step that rebuilds a table writes it into SQLite's log, and then from there into
   * the database file, which still has the old one: in the worst case the whole database, twice, and the index of that log.
   */
  readonly change: number
  /** Free now, with the files that are in the way of nobody: what a stopped copy left, a copy that is out of date, a cut-off change. */
  readonly free: number
}

function roomFor(client: DatabaseSync, path: string, form: number, freeBytes: FreeBytes): Room {
  const content = copySize(client)
  const copied = isCopied(client, path, form)
  const left =
    safeFileSize(partialOf(path)) +
    (copied ? 0 : safeFileSize(copyOf(path, form))) +
    (hasLog(client) ? 0 : safeFileSize(`${path}-wal`)) +
    // The change writes over it, or a new one takes its place.
    safeFileSize(`${path}-shm`)
  const pages = content / pragma(client, 'page_size')
  const logged = content + pages * LOG_FRAME_HEADER_BYTES
  const index = Math.ceil((pages + INDEX_BLOCK.headerPages) / INDEX_BLOCK.pages) * INDEX_BLOCK.bytes
  return {
    copy: copied ? 0 : content,
    change: content + logged + index,
    free: freeBytes(dirname(path)) + left,
  }
}

/** What is missing for the database file to grow to its size with everything in it; 0 when it fits. */
function missingToGrow(client: DatabaseSync, path: string, freeBytes: FreeBytes): number {
  const size = pragma(client, 'page_count') * pragma(client, 'page_size')
  const growth = Math.max(0, size - safeFileSize(path))
  return Math.max(0, growth - freeBytes(dirname(path)))
}

/** {@link missingToGrow}, when finished work is still in SQLite's log. */
const missingForLog = (client: DatabaseSync, path: string, freeBytes: FreeBytes): number =>
  hasLog(client) ? missingToGrow(client, path, freeBytes) : 0

const isFull = (error: unknown): boolean =>
  error instanceof Error &&
  ((error as { errcode?: number }).errcode === SQLITE_FULL || isFull(error.cause))

/**
 * Make a finished write or rename last through a power cut. Only for a folder, or a file that no connection has open: see
 * {@link hasLog}.
 */
function sync(path: string): void {
  const fd = openSync(path, 'r')
  try {
    fsyncSync(fd)
  } finally {
    closeSync(fd)
  }
}

/** The forms of the copies beside the database. */
const copiedForms = (path: string): number[] => {
  const prefix = `${basename(path)}.form-`
  return readdirSync(dirname(path))
    .filter(name => name.startsWith(prefix))
    .map(name => Number(name.slice(prefix.length)))
    .filter(form => Number.isInteger(form) && existsSync(copyOf(path, form)))
}

const readForm = (client: DatabaseSync): number => pragma(client, 'user_version')

/** Each row has an id of its own, and no start of a server and no change of the form makes one in these tables. */
const workIn = (client: DatabaseSync): unknown[] =>
  client
    .prepare(WORK)
    .all()
    .map(({ id }) => id)

/** A server began to listen with this database, which it writes down for {@link sinceCopy}. */
export const serverListens = (client: DatabaseSync): void =>
  writeStoreSetting({ client }, LISTENED, String(timesListened(client) + 1))

/** 0 for one that only an older Kovo used, which did not count. */
const timesListened = (client: DatabaseSync): number =>
  Number(readStoreSetting({ client }, LISTENED) ?? 0)

/**
 * {@link ModelKeys} of this database in the data folder `directory`. The database names the file of each key, and one that was replaced
 * has none any more. Before form 15 each model named its own.
 */
function modelKeysIn(client: DatabaseSync, directory: string): ModelKeys {
  const byProvider = client
    .prepare("SELECT 1 FROM pragma_table_info('model_profiles') WHERE name = 'provider_id'")
    .get()
  const named = byProvider
    ? 'SELECT credential_id AS id, EXISTS (SELECT 1 FROM model_profiles AS model WHERE model.enabled = 1 AND ' +
      'model.provider_id = model_providers.id) AS isOn FROM model_providers'
    : 'SELECT credential_id AS id, enabled AS isOn FROM model_profiles'
  const credentials = kovoCredentialsDir(directory)
  // Whatever it is that is wrong with the file: the server with this database asks for the key again.
  const isThere = ({ id }: Record<string, unknown>): boolean =>
    isOk(
      tryResult(
        () => readCredentialKey(credentials, String(id)),
        () => 'no_key' as const,
      ),
    )
  const models = client
    .prepare(
      byProvider
        ? 'SELECT model.id AS model, credential_id AS id FROM model_profiles AS model ' +
            'JOIN model_providers ON model_providers.id = model.provider_id'
        : 'SELECT id AS model, credential_id AS id FROM model_profiles',
    )
    .all()
  const modelsWithKey = models.filter(isThere).map(({ model }) => String(model))
  const keys = client.prepare(named).all()
  const on = keys.filter(({ isOn }) => isOn === 1)
  if (on.length > 0 ? on.every(isThere) : keys.some(isThere))
    return { modelKey: 'there', modelsWithKey }
  // A database from before the first key names none, but the file of a later one is there.
  const isGiven =
    keys.length > 0 ||
    (existsSync(credentials) && readdirSync(credentials).some(name => name.startsWith('model-')))
  return { modelKey: isGiven ? 'missing' : 'never', modelsWithKey }
}

/** What tells later what came after a copy ({@link sinceCopy}), and its key. */
interface InCopy {
  readonly keys: ModelKeys
  readonly work: ReadonlySet<unknown>
  readonly listened: number
}

/** Read the copy of `form` at `path`; null when it is damaged. `all`: also what is not asked for here has to be whole. */
function readCopy(path: string, form: number, how: 'all' | 'asked'): InCopy | null {
  try {
    const copy = openReadOnlySqlite(path)
    try {
      if (readForm(copy) !== form) return null
      if (how === 'all' && copy.prepare('PRAGMA quick_check(1)').get()?.quick_check !== 'ok')
        return null
      const keys = modelKeysIn(copy, dirname(path))
      return { work: new Set(workIn(copy)), listened: timesListened(copy), keys }
    } finally {
      copy.close()
    }
  } catch {
    // SQLite cannot even read it. Each caller says what that means, and none fails on a copy that it may not need.
    return null
  }
}

/** Has the database work that the copy has not? */
const hasWorkSince = (client: DatabaseSync, { work }: InCopy): boolean =>
  workIn(client).some(id => !work.has(id))

function sinceCopy(client: DatabaseSync, copy: InCopy | null): Since {
  if (copy === null) return 'unknown'
  if (hasWorkSince(client, copy)) return 'work'
  return timesListened(client) > copy.listened ? 'served' : 'nothing'
}

/**
 * The last two copies of an older form than the database has. Each form has one copy at most. Only the last one is what a way back takes,
 * so only that one is read through.
 */
function olderCopies(client: DatabaseSync, path: string): Pick<StoreDatabase, 'copy' | 'older'> {
  const form = readForm(client)
  const [last, before] = copiedForms(path)
    .filter(copied => copied < form)
    .toSorted((a, b) => b - a)
  const look = (copied: number | undefined, how: 'all' | 'asked'): StoreCopy | null => {
    if (copied === undefined) return null
    const at = copyOf(path, copied)
    const read = readCopy(at, copied, how)
    return {
      form: copied,
      file: basename(at),
      madeAt: statSync(at).mtimeMs,
      since: sinceCopy(client, read),
      ...(read?.keys ?? { modelKey: 'unknown', modelsWithKey: [] }),
    }
  }
  return { copy: look(last, 'all'), older: look(before, 'asked') }
}

/** May somebody still need this copy? Once work was saved after it, the version that did that worked. Nobody can use a damaged one. */
function isStillWayBack(client: DatabaseSync, path: string, form: number): boolean {
  const copy = readCopy(path, form, 'all')
  return copy !== null && !hasWorkSince(client, copy)
}

/** Beside the copy of `form`, which the database has, leave only those that somebody may still need. */
function removeOthers(client: DatabaseSync, path: string, form: number): void {
  for (const copied of copiedForms(path)) {
    const other = copyOf(path, copied)
    if (copied > form || (copied < form && !isStillWayBack(client, other, copied))) rmSync(other)
  }
  // Before the form changes: a power cut could else take the new copy away, or bring back one that is out of date.
  sync(dirname(path))
}

/** Save the database as it is, unless an earlier start did: then the change failed, or never began, and the copy is there. */
function saveCopy(client: DatabaseSync, path: string, form: number, freeBytes: FreeBytes): void {
  // Everything into the database file, so that its time tells of every later write.
  const missing = missingToGrow(client, path, freeBytes)
  if (missing > 0) throw new NoRoomForLogError(missing, roomFor(client, path, form, freeBytes))
  client.exec('PRAGMA wal_checkpoint(TRUNCATE)')
  const copy = copyOf(path, form)
  if (isCopied(client, path, form)) {
    if (readCopy(copy, form, 'all') !== null) return
    rmSync(copy)
  }
  const room = roomFor(client, path, form, freeBytes)
  if (room.free < room.copy) throw new NoRoomForCopyError(room)
  // Out of date. Nobody misses it: the database itself has this form, and all that was done since.
  rmSync(copy, { force: true })
  const partial = partialOf(path)
  rmSync(partial, { force: true })
  // SQLite writes into an empty file that is there, so the rights are right from the first byte.
  const mode = statSync(path).mode & 0o777
  writeFileSync(partial, '', { flag: 'wx', mode })
  chmodSync(partial, mode)
  try {
    client.prepare('VACUUM INTO ?').run(partial)
  } catch (error) {
    const written = safeFileSize(partial)
    rmSync(partial, { force: true })
    if (!isFull(error)) throw error
    throw new NoRoomForCopyError({ ...room, free: written })
  }
  sync(partial)
  const now = new Date()
  utimesSync(partial, now, now)
  utimesSync(path, now, now)
  renameSync(partial, copy)
}

/** The database file cannot grow to its new size. */
class DoesNotFitError extends Error {
  override readonly name = 'DoesNotFitError'

  constructor() {
    super('The changed database does not fit on the disk.')
  }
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
  if (!hasContent(client)) return changeForm(client, path, form, steps, freeBytes)
  tell({ stage: 'copy' })
  try {
    saveCopy(client, path, form, freeBytes)
    removeOthers(client, path, form)
    return changeForm(client, path, form, toldSteps(steps, form), freeBytes)
  } finally {
    tell({ stage: 'over' })
  }
}

/** The change itself, in one transaction. */
function changeForm(
  client: DatabaseSync,
  path: string,
  form: number,
  steps: readonly MigrationStep[],
  freeBytes: FreeBytes,
): MigrationRunReport {
  withBusyRetry(() => client.exec('BEGIN EXCLUSIVE'))
  try {
    const report = runSqliteMigrations(client, steps)
    // SQLite would finish the change in its log and then stand on a full disk, with a database that nobody can write to.
    if (missingToGrow(client, path, freeBytes) > 0) throw new DoesNotFitError()
    withBusyRetry(() => client.exec('COMMIT'))
    return report
  } catch (error) {
    // A full disk can have ended the transaction already.
    if (client.isTransaction) client.exec('ROLLBACK')
    if (!isFull(error) && !(error instanceof DoesNotFitError)) throw error
    const room = roomFor(client, path, form, freeBytes)
    // With all the room it can need, another disk was full, such as the one for SQLite's temporary files.
    throw room.free < room.change ? new NoRoomForChangeError('met', room, { cause: error }) : error
  }
}

/** The refusal of a server that reads forms up to `reads`; null when it opens the database, as far as can be seen. */
function refusalOf(
  client: DatabaseSync,
  path: string,
  form: number,
  reads: number,
  freeBytes: FreeBytes,
): Error | null {
  if (form > reads) return new SchemaDowngradeError(form, reads)
  if (form === reads) {
    const missing = missingForLog(client, path, freeBytes)
    return missing > 0 ? new NoRoomForLogError(missing, null) : null
  }
  const room = roomFor(client, path, form, freeBytes)
  if (room.free < room.copy) return new NoRoomForCopyError(room)
  return room.copy === 0 && room.free < room.change ? new NoRoomForChangeError('seen', room) : null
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
    let free: number | null = null
    const freeOnce: FreeBytes = disk => (free ??= freeBytes(disk))
    const refusal = refusalOf(client, path, form, reads, freeOnce)
    return {
      kind: 'database',
      form,
      reads,
      ...olderCopies(client, path),
      ...modelKeysIn(client, directory),
      refusal: refusal?.message ?? null,
      logFits: missingForLog(client, path, freeOnce) === 0,
    }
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
    const missing = missingToGrow(client, path, freeBytesOf)
    if (missing > 0) throw new NoRoomForLogError(missing, null)
    client.exec('PRAGMA wal_checkpoint(TRUNCATE)')
  } finally {
    client.close()
  }
  if (existsSync(`${path}-wal`)) throw new Error('Something still uses the database of Kovo.')
  return form
}

/** Give the database a second name, under which it stays. One that was killed right after this has done it already. */
function keepBeside(path: string, form: number): string {
  const directory = dirname(path)
  const prefix = `${STORE_FILE}.newer-form-`
  const { ino } = statSync(path)
  const given = readdirSync(directory).find(
    name => name.startsWith(prefix) && statSync(join(directory, name)).ino === ino,
  )
  if (given !== undefined) return given
  const name = `${prefix}${form}.${new Date().toISOString().replaceAll(':', '-')}`
  linkSync(path, join(directory, name))
  return name
}

/**
 * Put the copy in the place of the database, which stays beside it. Only a copy of an older form: with the same form the
 * change never came about, and the database has what was done since. No moment is without a database at `path`.
 */
export function goBack(directory: string): StoreBack {
  const path = join(directory, STORE_FILE)
  const lock = acquireProcessLock(directory)
  try {
    const look = lookAtStore(directory)
    if (look.kind === 'none' || look.copy === null) return { kind: 'nothing_to_put_back' }
    const { copy } = look
    if (copy.since === 'unknown')
      throw new Error(
        'The copy from before the update is damaged, so Kovo left its database as it is.',
      )
    const form = settle(path)
    // First, as this version reads them too: cut off after the next step, nobody would do it any more.
    try {
      readableForOlder(directory)
    } catch (error) {
      throw error instanceof NoRoomForFilesError ? new NoRoomToGoBackError(error) : error
    }
    const kept = keepBeside(path, form)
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
