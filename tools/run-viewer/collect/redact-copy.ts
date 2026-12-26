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
  isRedactionPlaceholder,
  REDACTED,
  redactPemPrivateKeys,
} from '../../../src/secret-redaction.ts'
import {
  isSensitiveCredentialKey,
  type NamedSecret,
  redact,
  redactExactValues,
  redactJsonValue,
  scrubSensitiveSubtree,
  splitForRedaction,
} from '../../../src/server/redact.ts'

export const CLEANED_MARKER = '.viewer-cleaned.json'
const CLEANER_SCHEMA_VERSION = 1
const CLEANER = 'vis2-collect'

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
    cleaner: CLEANER,
  }
  writeFileSync(join(dir, CLEANED_MARKER), `${JSON.stringify(marker, null, 2)}\n`, {
    mode: 0o600,
    flag: 'wx',
  })
}

/** Whether `dir` is a copy of this run that was marked cleaned; a missing, damaged or other run's marker says no. */
export function isMarkedCleaned(dir: string, runId: string): boolean {
  const path = join(dir, CLEANED_MARKER)
  if (!existsSync(path)) return false
  let marker: Record<string, unknown> | null
  try {
    marker = JSON.parse(readRegularFile(path).toString('utf8')) as Record<string, unknown> | null
  } catch {
    return false // half-written: nothing vouches for this folder's text
  }
  return (
    marker?.version === CLEANER_SCHEMA_VERSION &&
    marker.runId === runId &&
    marker.cleaner === CLEANER &&
    typeof marker.cleanedAt === 'string'
  )
}

// Credential shapes cleaned in copies only. Kovo's own redactor leaves them in saved exchanges, which its confirmation
// checks read back.

/**
 * The password in `scheme://user:password@host`, also with JSON-escaped slashes. It starts at `://`, not at the scheme, so
 * a long run of letters is read once.
 */
const URL_PASSWORD_RE =
  /(?<=[A-Za-z0-9+.-])(:(?:\\?\/){2}[^\s/?#:@"'<>`\\]*:)([^\s/?#"'<>`\\]+)(?=@)/g
/** A provider key with any number of hyphens, at a word start or right after an escape such as `\n` or `%3D`. */
const PROVIDER_KEY_RE = /(?:(?<![A-Za-z0-9])|(?<=\\[nrt]|%[0-9A-Fa-f]{2}))sk-[A-Za-z0-9_-]{20,}/g
const PRIVATE_KEY_BEGIN_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/
const HEADER_PAIR_NAME_RE = /^(?:(?:set-)?cookie|(?:proxy-)?authorization|x-api-key)$/i
/**
 * The same `{"name": "Cookie", "value": "…"}` pair with its quotes and the space between escaped, even over several lines
 * as in a shell script; {@link cleanJsonInText} reads the unescaped one in any key order. A value cut before its closing
 * quote runs to the end of the text.
 */
const HEADER_PAIR_TEXT_RE =
  /((?<!\\)(\\*)"name\2"[\s\\nrt]*:[\s\\nrt]*\2"(?:(?:set-)?cookie|(?:proxy-)?authorization|x-api-key)\2"[\s\\nrt]*,[\s\\nrt]*\2"value\2"[\s\\nrt]*:[\s\\nrt]*\2")[^]*?(?=(?<!\\)\2"|$)/gi

/** Every private key block, including one cut off before its end marker: nothing after its start can be told apart. */
function cleanPrivateKeys(text: string): string {
  const cleaned = redactPemPrivateKeys(text)
  const cut = cleaned.search(PRIVATE_KEY_BEGIN_RE)
  return cut === -1 ? cleaned : cleaned.slice(0, cut) + REDACTED
}

/** Where the string opened by the quote at `open` closes, or the end of the text when it was cut before that. */
function stringEnd(text: string, open: number): number {
  let end = text.indexOf('"', open + 1)
  while (end !== -1) {
    let slash = end
    while (text[slash - 1] === '\\') slash -= 1
    if ((end - slash) % 2 === 0) return end
    end = text.indexOf('"', end + 1)
  }
  return text.length
}

/** What may follow a string in JSON; a quote pair followed by anything else is not one string. */
const AFTER_STRING_RE = /\s*([:,}\]]|$)/y

/** The delimiter after a string that closes at `end` (empty at the end of the text), or null when none follows. */
function delimiterAfter(text: string, end: number): string | null {
  AFTER_STRING_RE.lastIndex = end + 1
  return AFTER_STRING_RE.exec(text)?.[1] ?? (end >= text.length ? '' : null)
}

/** One open bracket of the JSON found in a text. The text itself is the first one, as its start may have been cut off. */
interface JsonFrame {
  readonly open: '{' | '['
  /** Which strings in here are credentials whatever stands beside them: a header's list, or the values of a cookie list. */
  readonly cleans: 'all' | 'values' | 'none'
  /** Whether this is (part of) the `value` of an object that may still turn out to be a header. */
  readonly inValue: boolean
  /** Where this frame's strings start in the list of those held until their object's `name` is known. */
  readonly heldFrom: number
  key: string | null
  isHeader: boolean
}

const TEXT_FRAME: JsonFrame = {
  open: '{',
  cleans: 'none',
  inValue: false,
  heldFrom: 0,
  key: null,
  isHeader: false,
}

/**
 * Credentials that only the JSON around them gives away, in text that need not be JSON as a whole or may be cut: every
 * string in a sensitive header's list, the `value` of a `{ name, value }` header in any key order, and every `value` in a
 * `"cookies"` list, whatever the cookie is called. A list or object that never closes runs to the end of the text.
 */
function cleanJsonInText(text: string): string {
  const found: [start: number, end: number][] = []
  const held: [start: number, end: number][] = []
  const stack: JsonFrame[] = [{ ...TEXT_FRAME }]
  const settle = (frame: JsonFrame): void => {
    if (frame.isHeader) for (const span of held.slice(frame.heldFrom)) found.push(span)
    if (frame.isHeader || !frame.inValue) held.length = frame.heldFrom
  }
  /** The fields outside any bracket so far are one object's; what follows is not. */
  const endTextFrame = (): void => {
    settle(stack[0]!)
    stack[0] = { ...TEXT_FRAME }
  }
  const token = /(?<!\\)"|[[\]{}]/g
  let after = 0
  for (let at = token.exec(text); at; at = token.exec(text)) {
    const mark = at[0]
    const gap = text.slice(after, at.index).replace(/\s+/g, '')
    const key = gap === ':' ? stack.at(-1)!.key : null
    // Prose between two fields outside any bracket: they do not belong to one object.
    if (stack.length === 1 && !/^(?::[\w.+-]*)?,?$/.test(gap)) endTextFrame()
    const frame = stack.at(-1)!
    if (mark === '{' || mark === '[') {
      const isHeaderList = mark === '[' && key !== null && HEADER_PAIR_NAME_RE.test(key)
      const isCookies = mark === '[' && key === 'cookies'
      const inherited = frame.cleans === 'none' && isCookies ? 'values' : frame.cleans
      stack.push({
        open: mark,
        cleans: isHeaderList ? 'all' : inherited,
        inValue: frame.inValue || (frame.open === '{' && key === 'value'),
        heldFrom: held.length,
        key: null,
        isHeader: false,
      })
    } else if (mark !== '"') {
      if (stack.length === 1) endTextFrame()
      else if (frame.open === (mark === '}' ? '{' : '[')) {
        settle(frame)
        stack.pop()
      }
    } else {
      const start = at.index + 1
      let end = stringEnd(text, at.index)
      const delimiter = delimiterAfter(text, end)
      const isListItem = frame.cleans === 'all' && frame.open === '['
      const isValue = key !== null || isListItem
      if (!isValue && delimiter === null) {
        // A stray quote: the next one may open a string.
        if (stack.length === 1) endTextFrame()
        else frame.key = null
        after = start
        continue
      }
      // A string cut off at a line end: the quote found belongs to a later line.
      const line = delimiter === null ? text.indexOf('\n', start) : -1
      if (line !== -1 && line < end) end = line
      if (!isValue && delimiter === ':') frame.key = text.slice(start, end).toLowerCase()
      else {
        const inObjectValue = frame.open === '{' && key === 'value'
        if (key === 'name' && HEADER_PAIR_NAME_RE.test(text.slice(start, end))) frame.isHeader = true
        if (end > start) {
          if (frame.cleans === 'all' || (frame.cleans === 'values' && key === 'value'))
            found.push([start, end])
          else if (frame.inValue || inObjectValue) held.push([start, end])
        }
        frame.key = null
      }
      token.lastIndex = end + 1
    }
    after = token.lastIndex
  }
  for (const frame of stack.reverse()) settle(frame)

  let out = ''
  let copied = 0
  for (const [start, end] of found.sort((a, b) => a[0] - b[0])) {
    out += text.slice(copied, start) + REDACTED
    copied = end
  }
  return out + text.slice(copied)
}

function cleanKnownShapes(text: string): string {
  return cleanJsonInText(cleanPrivateKeys(text))
    .replace(HEADER_PAIR_TEXT_RE, (_match, lead: string) => lead + REDACTED)
    .replace(URL_PASSWORD_RE, (match, lead: string, password: string) =>
      isRedactionPlaceholder(password) ? match : lead + REDACTED,
    )
    .replace(PROVIDER_KEY_RE, REDACTED)
}

/** Exact logins and known shapes go first over the whole text, so none can hide across the pieces the general rules read. */
const cleanWholeText = (text: string, { secrets }: Cleaner): string =>
  cleanKnownShapes(redactExactValues(text, secrets))

/** A way of writing text in which every match of `unit` stands for exactly one character. */
interface Encoding {
  readonly unit: RegExp
  readonly decode: (unit: string) => string
  readonly encode: (text: string) => string
}

/** `\u005c` stays as it is, so each decoding at least halves the backslashes. */
const JSON_ESCAPES: Encoding = {
  unit: /\\(?:["\\/bfnrt]|u(?!005[cC])[0-9A-Fa-f]{4})/g,
  decode: unit => JSON.parse(`"${unit}"`) as string,
  encode: text => JSON.stringify(text).slice(1, -1),
}

const percentEncode = (text: string): string =>
  text.replace(/[^\w.~-]/g, char => {
    const code = char.charCodeAt(0)
    return code > 0xff ? char : `%${code.toString(16).toUpperCase().padStart(2, '0')}`
  })

/** One byte per character, however many times its `%` was itself encoded. */
const PERCENT: Encoding = {
  unit: /%(?:25)*[0-9A-Fa-f]{2}/g,
  decode: unit => String.fromCharCode(Number.parseInt(unit.slice(-2), 16)),
  encode: text => text.split(REDACTED).map(percentEncode).join(REDACTED),
}
/** The same in a form body, where `+` is a space. */
const FORM: Encoding = {
  ...PERCENT,
  unit: /%(?:25)*[0-9A-Fa-f]{2}|\+/g,
  decode: unit => (unit === '+' ? ' ' : PERCENT.decode(unit)),
}

/** Clean what `raw` says once decoded. Only the part a rule changed is written anew; all around it keeps its bytes. */
function cleanDecoded(raw: string, { unit, decode, encode }: Encoding, cleaner: Cleaner): string {
  const decoded = raw.replace(unit, decode)
  if (decoded === raw) return raw
  const cleaned = cleanText(decoded, cleaner)
  if (cleaned === decoded) return raw
  const shorter = Math.min(decoded.length, cleaned.length)
  let head = 0
  while (head < shorter && decoded[head] === cleaned[head]) head += 1
  let tail = 0
  while (tail < shorter - head && decoded.at(-1 - tail) === cleaned.at(-1 - tail)) tail += 1
  const rawOffset = (offset: number): number => {
    let extra = 0
    for (const match of raw.matchAll(unit)) {
      if (match.index - extra >= offset) break
      extra += match[0].length - 1
    }
    return offset + extra
  }
  return (
    raw.slice(0, rawOffset(head)) +
    encode(cleaned.slice(head, cleaned.length - tail)) +
    raw.slice(rawOffset(decoded.length - tail))
  )
}

/**
 * Clean the text inside JSON strings that no parser can read, such as those of a cut tool output. Every stretch between
 * two unescaped quotes or line ends is read, so it does not matter whether the start or the end was cut off.
 */
function cleanEscaped(text: string, cleaner: Cleaner): string {
  if (!text.includes('\\')) return text
  let out = ''
  let start = 0
  for (const { 0: mark, index } of text.matchAll(/\\[^\n\r]|["\n\r]/g)) {
    if (mark.startsWith('\\')) continue
    out += cleanDecoded(text.slice(start, index), JSON_ESCAPES, cleaner) + mark
    start = index + 1
  }
  return out + cleanDecoded(text.slice(start), JSON_ESCAPES, cleaner)
}

/** Clean percent-encoded text one URL part at a time, so a rule that reads to the end of a line stops at the next parameter. */
function cleanPercentEncoded(text: string, cleaner: Cleaner): string {
  if (!text.includes('%')) return text
  return text.replace(/[?&#]?[^\s"'`<>\\?&#]+/g, part =>
    part.includes('%')
      ? cleanDecoded(cleanDecoded(part, PERCENT, cleaner), FORM, cleaner)
      : part,
  )
}

/** A credential field cut before its closing quote, which the general rules need: its value runs to the end of the text. */
function cleanCutField(text: string, { isOwnId }: Cleaner): string {
  let open = text.lastIndexOf('"')
  while (open > 0 && text[open - 1] === '\\') open = text.lastIndexOf('"', open - 1)
  const key = /"([^"\\]+)"\s*:\s*$/.exec(text.slice(0, Math.max(open, 0)))?.[1]
  const value = text.slice(open + 1)
  if (key === undefined || !isSensitiveCredentialKey(key)) return text
  if (value.trim() === '' || isRedactionPlaceholder(value) || isOwnId(value)) return text
  return text.slice(0, open + 1) + REDACTED
}

function cleanPlainText(text: string, cleaner: Cleaner): string {
  const { secrets } = cleaner
  const whole = cleanCutField(cleanWholeText(text, cleaner), cleaner)
  return splitForRedaction(cleanPercentEncoded(cleanEscaped(whole, cleaner), cleaner))
    .map(piece => redact(piece, secrets))
    .join('')
}

const isCookieList = (key: string, item: unknown): item is unknown[] =>
  key.toLowerCase() === 'cookies' && Array.isArray(item)

/** A browser's saved cookies: the list's own key says what its values are, so the cookie names do not matter. */
const cleanCookie = (cookie: unknown): unknown =>
  cookie !== null &&
  typeof cookie === 'object' &&
  'value' in cookie &&
  typeof cookie.value === 'string' &&
  cookie.value !== ''
    ? { ...cookie, value: REDACTED }
    : cookie

function cleanJson(value: unknown, cleaner: Cleaner): unknown {
  // A string may itself hold JSON, such as a saved tool output. A login that is JSON goes first, while it is whole.
  if (typeof value === 'string')
    return cleanText(redactExactValues(value, cleaner.secrets), cleaner)
  if (Array.isArray(value)) return value.map(item => cleanJson(item, cleaner))
  if (value === null || typeof value !== 'object') return redactJsonValue(value, cleaner.secrets)
  const { name } = value as { name?: unknown }
  const isHeaderPair = typeof name === 'string' && HEADER_PAIR_NAME_RE.test(name)
  return Object.fromEntries(
    Object.entries(value).flatMap(([key, item]): [string, unknown][] => {
      if (isHeaderPair && key === 'value') return [[key, scrubSensitiveSubtree(item)]]
      const ownId = typeof item === 'string' && cleaner.isOwnId(item)
      return isSensitiveCredentialKey(key) && !ownId
        ? Object.entries(redactJsonValue({ [key]: item }, cleaner.secrets))
        : [[cleanPlainText(key, cleaner), cleanJson(isCookieList(key, item) ? item.map(cleanCookie) : item, cleaner)]]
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
  // A repeated key is dropped by the parser, so a secret under it shows only in the original text.
  const unchanged =
    JSON.stringify(cleaned) === JSON.stringify(parsed) && cleanWholeText(text, cleaner) === text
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
