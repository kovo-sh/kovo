/**
 * Second-pass cleaning of a run's saved text with its test logins, on private copies only: nothing here writes to the
 * source run, and the logins themselves are only ever held in memory.
 */
import {
  chmodSync,
  closeSync,
  constants,
  copyFileSync,
  existsSync,
  fstatSync,
  openSync,
  readFileSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import {
  isSensitiveCredentialKey,
  type NamedSecret,
  redact,
  redactExactValues,
  redactJsonValue,
  splitForRedaction,
} from '../../../src/server/redact.ts'

export const CLEANED_MARKER = '.viewer-cleaned.json'
const CLEANER_SCHEMA_VERSION = 1

export interface Cleaner {
  readonly secrets: readonly NamedSecret[]
  /**
   * Whether a value is one of Kovo's own IDs. Records name an agent under a `sessionId` key, which the key-name rule would
   * blank as if it were a login session, so nothing would say any more which agent a record belongs to.
   */
  readonly isOwnId: (value: string) => boolean
}

export function writeCleanedMarker(dir: string, runId: string, fromHost: string, at: string): void {
  const marker = {
    version: CLEANER_SCHEMA_VERSION,
    cleanedAt: at,
    runId,
    fromHost,
    cleaner: 'vis2-collect',
  }
  writeFileSync(join(dir, CLEANED_MARKER), `${JSON.stringify(marker, null, 2)}\n`, {
    mode: 0o600,
    flag: 'wx',
  })
}

/** Exact logins go first over the whole text, so none can hide across the pieces the general rules read. */
function cleanPlainText(text: string, { secrets }: Cleaner): string {
  return splitForRedaction(redactExactValues(text, secrets))
    .map(piece => redact(piece, secrets))
    .join('')
}

function cleanJson(value: unknown, cleaner: Cleaner): unknown {
  if (typeof value === 'string') return cleanPlainText(value, cleaner)
  if (Array.isArray(value)) return value.map(item => cleanJson(item, cleaner))
  if (value === null || typeof value !== 'object') return redactJsonValue(value, cleaner.secrets)
  return Object.fromEntries(
    Object.entries(value).flatMap(([key, item]): [string, unknown][] => {
      const ownId = typeof item === 'string' && cleaner.isOwnId(item)
      return isSensitiveCredentialKey(key) && !ownId
        ? Object.entries(redactJsonValue({ [key]: item }, cleaner.secrets))
        : [[cleanPlainText(key, cleaner), cleanJson(item, cleaner)]]
    }),
  )
}

function parseJsonContainer(text: string): object | null {
  const start = text.trimStart()[0]
  if (start !== '{' && start !== '[') return null
  try {
    return JSON.parse(text) as object
  } catch {
    return null // not JSON after all: the caller cleans it as plain text
  }
}

/** Clean one saved text. JSON is cleaned value by value, so it stays valid, and keeps its bytes when nothing changed. */
export function cleanText(text: string, cleaner: Cleaner): string {
  const parsed = parseJsonContainer(text)
  if (parsed === null) return cleanPlainText(text, cleaner)
  const cleaned = cleanJson(parsed, cleaner)
  // A repeated key is dropped by the parser, so a login under it shows only in the original text.
  const unchanged =
    JSON.stringify(cleaned) === JSON.stringify(parsed) &&
    redactExactValues(text, cleaner.secrets) === text
  return unchanged ? text : JSON.stringify(cleaned, null, text.includes('\n') ? 2 : undefined)
}

/** {@link cleanText} for a whole file, which may hold one JSON value per line. */
export function cleanFileText(text: string, cleaner: Cleaner): string {
  if (parseJsonContainer(text) !== null) return cleanText(text, cleaner)
  const lines = text.split('\n')
  const isJsonLines = lines.every(line => line.trim() === '' || parseJsonContainer(line) !== null)
  return isJsonLines
    ? lines.map(line => cleanText(line, cleaner)).join('\n')
    : cleanPlainText(text, cleaner)
}

/** Bytes of a regular file, refusing a symlink swapped in since the folder was listed. */
export function readRegularFile(path: string): Buffer {
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK)
  try {
    if (!fstatSync(fd).isFile()) throw new Error('not a regular file')
    return readFileSync(fd)
  } finally {
    closeSync(fd)
  }
}

const fileStamp = (path: string): string => {
  const stat = statSync(path, { throwIfNoEntry: false })
  return stat ? `${stat.ino}:${stat.size}:${stat.mtimeMs}` : 'absent'
}

/**
 * Copy a SQLite file and its unmerged changes by bytes, then merge them in the copy. SQLite never opens the source: even
 * a read-only open updates an existing `-shm` file.
 */
export function snapshotSqlite(source: string, copy: string): void {
  const parts = ['', '-wal', '-journal']
  const stamps = () => parts.map(part => fileStamp(source + part)).join(' ')
  const before = stamps()
  for (const part of parts)
    if (existsSync(source + part)) {
      copyFileSync(source + part, copy + part, constants.COPYFILE_EXCL | constants.COPYFILE_FICLONE)
      chmodSync(copy + part, 0o600) // a finished database may be read-only
    }
  if (stamps() !== before) throw new Error('database changed while it was being copied')
  const db = new DatabaseSync(copy)
  try {
    db.exec('PRAGMA journal_mode = DELETE')
    const check = db.prepare('PRAGMA quick_check(1)').get() as { quick_check: string }
    if (check.quick_check !== 'ok') throw new Error('database is damaged')
  } finally {
    db.close()
  }
}

const quoted = (name: string): string => `"${name.replaceAll('"', '""')}"`

interface TableRow {
  readonly schema: string
  readonly name: string
  readonly type: string
  readonly wr: number
}
const tablesOf = (db: DatabaseSync): TableRow[] =>
  (db.prepare('PRAGMA table_list').all() as unknown as TableRow[]).filter(
    ({ schema, name }) => schema === 'main' && !name.startsWith('sqlite_'),
  )

interface ColumnRow {
  readonly name: string
  readonly pk: number
  readonly hidden: number
}

/** A database value holding bytes is cleaned as text, or emptied when it is not text. */
function cleanBytes(bytes: Uint8Array, cleaner: Cleaner): Uint8Array {
  const text = decodeText(bytes)
  if (text === null) return new Uint8Array()
  const cleaned = cleanText(text, cleaner)
  return cleaned === text ? bytes : Buffer.from(cleaned)
}

/** The UTF-8 text in `bytes`, or null when they are something else. */
export function decodeText(bytes: Uint8Array): string | null {
  if (bytes.includes(0)) return null
  try {
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes)
  } catch {
    return null // not UTF-8
  }
}

function cleanTable(db: DatabaseSync, table: TableRow, cleaner: Cleaner): void {
  const columns = (
    db.prepare(`PRAGMA table_xinfo(${quoted(table.name)})`).all() as unknown as ColumnRow[]
  ).filter(column => column.hidden === 0)
  const keys = table.wr
    ? columns.filter(column => column.pk > 0).map(column => quoted(column.name))
    : ['rowid']
  const where = keys.map(key => `${key} = ?`).join(' AND ')
  const read = db.prepare(
    `SELECT ${columns.map(column => quoted(column.name)).join(', ')} FROM ${quoted(table.name)} WHERE ${where}`,
  )
  read.setReturnArrays(true)
  read.setReadBigInts(true)
  const list = db.prepare(`SELECT ${keys.join(', ')} FROM ${quoted(table.name)}`)
  list.setReturnArrays(true)
  list.setReadBigInts(true)
  // Listed up front: rows are updated while they are walked.
  for (const key of list.all() as unknown as (string | bigint)[][]) {
    const row = read.get(...key) as unknown as (string | bigint | number | Uint8Array | null)[]
    const changed = columns.flatMap((column, i) => {
      const value = row[i]!
      const cleaned =
        typeof value === 'string'
          ? cleanText(value, cleaner)
          : value instanceof Uint8Array
            ? cleanBytes(value, cleaner)
            : value
      return cleaned === value ? [] : [{ name: quoted(column.name), cleaned }]
    })
    if (changed.length === 0) continue
    db.prepare(
      `UPDATE ${quoted(table.name)} SET ${changed.map(c => `${c.name} = ?`).join(', ')} WHERE ${where}`,
    ).run(...changed.map(c => c.cleaned), ...key)
  }
}

/** Drop every other run of a database that holds several, with the projects only they used. */
function keepOnlyRun(db: DatabaseSync, runId: string): void {
  db.prepare('DELETE FROM runs WHERE id <> ?').run(runId)
  for (const table of tablesOf(db)) {
    const columns = db.prepare(`PRAGMA table_info(${quoted(table.name)})`).all()
    if (columns.some(column => column.name === 'run_id'))
      db.prepare(`DELETE FROM ${quoted(table.name)} WHERE run_id <> ?`).run(runId)
  }
  db.exec('DELETE FROM projects WHERE id NOT IN (SELECT project_id FROM runs)')
}

/**
 * Clean every text of a private SQLite copy in place, then rewrite the file so no replaced text stays in free pages.
 * Search indexes are dropped: they repeat the text word by word. `onlyRun` first removes every other run.
 */
export function cleanSqlite(path: string, cleaner: Cleaner, onlyRun: string | null): void {
  const db = new DatabaseSync(path, { enableForeignKeyConstraints: onlyRun !== null })
  try {
    const triggers = db
      .prepare("SELECT name, sql FROM sqlite_master WHERE type = 'trigger'")
      .all() as { name: string; sql: string }[]
    db.exec('BEGIN')
    // Triggers guard live records (append-only logs, confirmations); they return once the text is clean.
    for (const { name } of triggers) db.exec(`DROP TRIGGER ${quoted(name)}`)
    for (const table of tablesOf(db))
      if (table.type === 'virtual') db.exec(`DROP TABLE ${quoted(table.name)}`)
    if (onlyRun !== null) keepOnlyRun(db, onlyRun)
    db.exec('COMMIT')
    db.exec('PRAGMA foreign_keys = OFF; BEGIN')
    for (const table of tablesOf(db)) if (table.type === 'table') cleanTable(db, table, cleaner)
    for (const { sql } of triggers) db.exec(sql)
    db.exec('COMMIT; VACUUM')
  } finally {
    db.close()
  }
}
