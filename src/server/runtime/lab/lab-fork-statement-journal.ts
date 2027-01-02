/**
 * Cloned DB server statement journal (`layer: runtime`; Seam Edge `E3` producer): the
 * statements a fork's OWN cloned server executed, read back from the server's own log, so the record survives TLS and
 * attached stacks (no wire tap in between). Two engine journals, both written by the server itself:
 *
 *   - PostgreSQL `csvlog` (`log_statement=all`, `log_error_verbosity=verbose`): a row is a statement ONLY when the
 *     server's own source location says its statement logger wrote it (`exec_simple_query` -> `simple`,
 *     `exec_execute_message` -> `execute`). User text a function logs (`RAISE LOG 'statement: ...'`) carries another
 *     location and is never a statement; a statement-shaped row with no location (verbosity not `verbose`) makes the
 *     whole read `unattested`. A statement the server rejects before its statement logger runs (a syntax error) is
 *     journaled only on its `ERROR` / `FATAL` / `PANIC` row, in the `query` column (the client's top-level statement;
 *     a nested query rides `internal_query`, never read) -> `failed`. A prepared execute's bound values ride `detail`
 *     (`parameters: $1 = '...'`) and never join its `sql`: a bound value is data the server never parsed as SQL.
 *     Severities and message prefixes are read in the server's untranslated words (the clone's argv pins
 *     `lc_messages=C`); a row in any other language makes the whole read `unattested`, never a read without it.
 *     A superuser session may `SET log_statement = 'none'` (the role fence, `lab-fork-pg-flags.ts`, binds every other
 *     role to the clone's argv), so ANY record a superuser role wrote makes the read `unattested`: the caller keeps the
 *     wire tap for that server.
 *   - MySQL / MariaDB `general_log` TABLE (`log_output=TABLE`), read as `HEX(argument)` so no byte of a statement is
 *     escaped or split: `Query` -> `simple`, `Execute` -> `execute`, `Prepare` -> `prepare`; session events are skipped.
 *
 * Reads are cursored (`since`: journal records already consumed) and fail closed: an unterminated last record is
 * `truncated` (its statements before it stand, the cursor stops before it), an unreadable shape is `unattested`.
 *
 * {@link openForkStatementBracket} brackets one probe. PostgreSQL's log collector writes behind the server, so a bracket
 * closes on a flush nonce: a connection attempt as a role named by the host's fresh nonce, which no server admits. Its
 * `FATAL` row passes through the collector's one pipe after every statement answered before it, so once it is in the file
 * so are they. MySQL writes its table before it runs a statement and needs no nonce.
 */
import { randomBytes } from 'node:crypto'
import { posix } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { assertNever } from '../../../shared/run-status.ts'
import { TARGET_LOG_READ_TIMEOUT_MS } from '../../core/budgets/run-safety-budgets-lab.ts'
import type {
  ForkStatementJournalSpec,
  PgCsvlogTrust,
} from '../../core/ports/guest-witness-ports.ts'
import { passwordEnv } from './db-engine/stream.ts'
import { pgStatementCsvlogPath } from './lab-fork-pg-flags.ts'

export type ForkStatementKind = 'simple' | 'execute' | 'prepare' | 'failed'

/** One statement the cloned server attests it ran, in journal order. */
export interface ForkStatement {
  /** Journal record index (0-based, over every record, statement or not). */
  readonly record: number
  /** The server's session (`csvlog` `session_id`, `general_log` `thread_id`). */
  readonly session: string
  /** The server's own timestamp text. */
  readonly at: string
  readonly kind: ForkStatementKind
  readonly sql: string
}

export type ForkStatementRead =
  | {
      readonly kind: 'complete'
      readonly statements: readonly ForkStatement[]
      readonly cursor: number
    }
  | {
      readonly kind: 'truncated'
      readonly statements: readonly ForkStatement[]
      readonly cursor: number
      readonly cause: string
    }
  /** `superuser_positive_only`: every statement stands, and one that is missing proves nothing. */
  | {
      readonly kind: 'positive_only'
      readonly statements: readonly ForkStatement[]
      readonly cursor: number
      readonly reason: string
    }
  | { readonly kind: 'unattested'; readonly reason: string }

/** `csvlog` columns every supported server writes (PostgreSQL 13+: 24-26 columns). */
const CSV = {
  logTime: 0,
  userName: 1,
  sessionId: 5,
  severity: 11,
  message: 13,
  query: 19,
  location: 21,
} as const
const CSV_MIN_COLUMNS = 23

/** Statement-logger locations: the server's own function names in `exec_*_message` / `exec_simple_query`. */
const PG_STATEMENT_LOCATIONS: readonly (readonly [string, ForkStatementKind, string])[] = [
  ['exec_simple_query, ', 'simple', 'statement: '],
  ['exec_execute_message, ', 'execute', 'execute '],
]

/** Severities whose row carries the failing client statement in `query` (`log_min_error_statement=error`). */
// @syntactic-regex: wire-grammar PostgreSQL csvlog `error_severity` column values — never a semantic classification
const PG_ERROR_SEVERITIES = new Set(['ERROR', 'FATAL', 'PANIC'])

/** Every other untranslated severity a row may carry; only a `LOG` row is ever a statement. */
// @syntactic-regex: wire-grammar PostgreSQL csvlog `error_severity` column values — never a semantic classification
const PG_NOTICE_SEVERITIES = new Set(['DEBUG', 'INFO', 'NOTICE', 'WARNING'])

/** The one other row the statement loggers' functions write (`log_duration`, `log_min_duration_statement`). */
const PG_DURATION_PREFIX = 'duration: '

/** RFC 4180 records of a `csvlog` file; `rest` is an unterminated last record (`''` when the file ends cleanly). */
function csvRecords(text: string): { readonly records: string[][]; readonly rest: string } {
  const records: string[][] = []
  let fields: string[] = []
  let field = ''
  let quoted = false
  let start = 0
  for (let i = 0; i < text.length; i += 1) {
    const ch = text.charAt(i)
    if (quoted) {
      if (ch !== '"') field += ch
      else if (text.charAt(i + 1) === '"') {
        field += '"'
        i += 1
      } else quoted = false
    } else if (ch === '"') quoted = true
    else if (ch === ',') {
      fields.push(field)
      field = ''
    } else if (ch === '\n') {
      fields.push(field)
      records.push(fields)
      ;[fields, field, start] = [[], '', i + 1]
    } else if (ch !== '\r') field += ch
  }
  return { records, rest: text.slice(start) }
}

/** The statement a `csvlog` row attests, `null` for any other row, or `unattested` for one that may hide a statement. */
function pgStatementOf(
  row: readonly string[],
  record: number,
): ForkStatement | null | { readonly unattested: string } {
  const message = row[CSV.message] ?? ''
  const location = row[CSV.location] ?? ''
  const severity = row[CSV.severity] ?? ''
  const at = row[CSV.logTime] ?? ''
  const session = row[CSV.sessionId] ?? ''
  if (PG_ERROR_SEVERITIES.has(severity)) {
    const sql = row[CSV.query] ?? ''
    if (sql === '') return null
    // A location-less error row: verbosity is not the clone's `verbose`, so no row of the read is attested.
    if (location === '') return { unattested: 'csvlog_location_absent' }
    return { record, session, at, kind: 'failed', sql }
  }
  if (PG_NOTICE_SEVERITIES.has(severity)) return null
  if (severity !== 'LOG') return { unattested: 'csvlog_severity_unreadable' }
  for (const [where, kind, prefix] of PG_STATEMENT_LOCATIONS) {
    if (!message.startsWith(prefix)) continue
    if (location === '') return { unattested: 'csvlog_location_absent' }
    if (!location.startsWith(where)) continue
    // `execute <name>: <sql>`: the driver-chosen name ends at the first `: `.
    const sql = kind === 'simple' ? message.slice(prefix.length) : afterFirst(message, ': ')
    if (sql === null) return { unattested: 'csvlog_execute_unreadable' }
    return { record, session, at, kind, sql }
  }
  // The statement logger wrote this row, in words the reader does not know (a translated `statement: `).
  if (
    PG_STATEMENT_LOCATIONS.some(([where]) => location.startsWith(where)) &&
    !message.startsWith(PG_DURATION_PREFIX)
  )
    return { unattested: 'csvlog_message_unreadable' }
  return null
}

const afterFirst = (text: string, sep: string): string | null => {
  const at = text.indexOf(sep)
  return at < 0 ? null : text.slice(at + sep.length)
}

/** The statements of `records[from, to)`, or why one of its rows cannot be read. */
function pgStatementsIn(
  records: readonly (readonly string[])[],
  from: number,
  to: number,
): readonly ForkStatement[] | { readonly unattested: string } {
  const statements: ForkStatement[] = []
  for (let record = from; record < to; record += 1) {
    const row = records[record] ?? []
    if (row.length < CSV_MIN_COLUMNS) return { unattested: 'csvlog_columns' }
    const statement = pgStatementOf(row, record)
    if (statement === null) continue
    if ('unattested' in statement) return statement
    statements.push(statement)
  }
  return statements
}

/** Normalize a PostgreSQL `csvlog` file's records from `since` on; any record of a `superuserRoles` role refuses it. */
export function parsePgCsvlog(
  text: string,
  since: number,
  superuserRoles: readonly string[],
): ForkStatementRead {
  if (superuserRoles.length === 0) return { kind: 'unattested', reason: 'csvlog_superusers_unread' }
  const superusers = new Set(superuserRoles)
  const { records, rest } = csvRecords(text)
  const cursor = records.length
  if (cursor < since) return { kind: 'unattested', reason: 'csvlog_rotated' }
  if (records.slice(since).some(row => superusers.has(row[CSV.userName] ?? '')))
    return { kind: 'unattested', reason: SUPERUSER_SESSION }
  const statements = pgStatementsIn(records, since, cursor)
  if ('unattested' in statements) return { kind: 'unattested', reason: statements.unattested }
  if (rest !== '')
    return { kind: 'truncated', statements, cursor, cause: 'csvlog_record_unterminated' }
  return { kind: 'complete', statements, cursor }
}

const SUPERUSER_SESSION = 'csvlog_superuser_session'

/** Whether `row` is the last its session writes: its disconnection, or the error that ended it. */
const endsSession = (row: readonly string[]): boolean =>
  (row[CSV.location] ?? '').startsWith('log_disconnections, ') ||
  row[CSV.severity] === 'FATAL' ||
  row[CSV.severity] === 'PANIC'

/**
 * What the window `records[since, to)` proves, by role and session columns alone. A superuser session with a row in the
 * window, or one that opened before it and has not ended, may have run statements it kept out of the log.
 */
export function pgCsvlogTrustOf(
  records: readonly (readonly string[])[],
  window: { readonly since: number; readonly to: number },
  superuserRoles: readonly string[],
): PgCsvlogTrust {
  const superusers = new Set(superuserRoles)
  const open = new Set<string>()
  for (const [at, row] of records.slice(0, window.to).entries()) {
    if (!superusers.has(row[CSV.userName] ?? '')) continue
    if (at >= window.since) return 'superuser_positive_only'
    const session = row[CSV.sessionId] ?? ''
    if (endsSession(row)) open.delete(session)
    else open.add(session)
  }
  return open.size > 0 ? 'superuser_positive_only' : 'non_superuser_complete'
}

/** A `general_log` `command_type` (the server's own protocol command) as a statement kind; null for session events. */
function mysqlKindOf(command: string): ForkStatementKind | null {
  switch (command) {
    case 'Query':
      return 'simple'
    case 'Execute':
      return 'execute'
    case 'Prepare':
      return 'prepare'
    default:
      return null
  }
}

/** The `general_log` read: file order (a CSV-engine table), the argument hex-encoded. */
const GENERAL_LOG_QUERY =
  'SELECT event_time, thread_id, command_type, HEX(argument) FROM mysql.general_log'

const HEX_DIGITS = '0123456789abcdefABCDEF'

/** Normalize `--batch --skip-column-names` rows of {@link GENERAL_LOG_QUERY} from `since` on. */
export function parseMysqlGeneralLog(tsv: string, since: number): ForkStatementRead {
  const lines = tsv.split('\n')
  const rest = lines.pop() ?? ''
  if (lines.length < since) return { kind: 'unattested', reason: 'general_log_rotated' }
  const statements: ForkStatement[] = []
  for (let record = since; record < lines.length; record += 1) {
    const [at = '', session = '', command = '', hex = '', ...extra] = (lines[record] ?? '').split(
      '\t',
    )
    if (extra.length > 0 || hex.length % 2 !== 0 || [...hex].some(c => !HEX_DIGITS.includes(c)))
      return { kind: 'unattested', reason: 'general_log_row_unreadable' }
    const kind = mysqlKindOf(command)
    if (kind === null) continue
    const sql = Buffer.from(hex, 'hex').toString('utf8')
    statements.push({ record, session, at, kind, sql })
  }
  const cursor = lines.length
  if (rest !== '')
    return { kind: 'truncated', statements, cursor, cause: 'general_log_row_unterminated' }
  return { kind: 'complete', statements, cursor }
}

/** Runs one admitted engine argv and answers its stdout; rejects on a non-zero exit. */
export type JournalRun = (argv: string[], signal: AbortSignal) => Promise<string>

type PgJournal = Extract<ForkStatementJournalSpec, { readonly kind: 'postgres' }>

const readCsvlog = (run: JournalRun, journal: PgJournal, signal: AbortSignal): Promise<string> =>
  run(['exec', journal.container, 'cat', pgStatementCsvlogPath(journal.dataDirectory)], signal)

/** Read the journal's statements from `since` on through `run` (an admitted engine executor). */
export async function readForkStatements(
  run: JournalRun,
  journal: ForkStatementJournalSpec,
  since: number,
  signal: AbortSignal,
): Promise<ForkStatementRead> {
  switch (journal.kind) {
    case 'postgres':
      return parsePgCsvlog(await readCsvlog(run, journal, signal), since, journal.superuserRoles)
    case 'mysql_admin': {
      const { container, clientBin, login } = journal
      const argv = [
        ...['exec', ...passwordEnv(login.auth, 'MYSQL_PWD'), container, clientBin, ...login.argv],
        ...['--batch', '--skip-column-names', '-e', GENERAL_LOG_QUERY],
        // Before the client's own first query: of the host's session the journal keeps this one statement.
        '--init-command=SET SESSION sql_log_off = 1',
      ]
      return parseMysqlGeneralLog(await run(argv, signal), since)
    }
    case 'no_admin_login':
      return { kind: 'unattested', reason: 'general_log_no_admin_login' }
    default:
      return assertNever(journal)
  }
}

/** One bracket over one journal: `close` reads what the server attests it ran since the bracket opened. */
export interface ForkStatementBracket {
  readonly close: (signal: AbortSignal) => Promise<ForkStatementRead>
}

/** Open a bracket at the journal's current end (module doc). */
export async function openForkStatementBracket(
  run: JournalRun,
  journal: ForkStatementJournalSpec,
  signal: AbortSignal,
): Promise<ForkStatementBracket> {
  switch (journal.kind) {
    case 'postgres': {
      const since = csvRecords(await readCsvlog(run, journal, signal)).records.length
      return { close: s => closePgBracket(run, journal, since, s) }
    }
    case 'mysql_admin':
    case 'no_admin_login': {
      const before = await readForkStatements(run, journal, 0, signal)
      if (before.kind === 'unattested') return { close: async () => before }
      return { close: s => readForkStatements(run, journal, before.cursor, s) }
    }
    default:
      return assertNever(journal)
  }
}

async function closePgBracket(
  run: JournalRun,
  journal: PgJournal,
  since: number,
  signal: AbortSignal,
): Promise<ForkStatementRead> {
  const { superuserRoles } = journal
  if (superuserRoles.length === 0) return { kind: 'unattested', reason: 'csvlog_superusers_unread' }
  const fence = await fencePgJournal(run, journal, signal)
  if (fence.kind === 'unsettled')
    return { kind: 'truncated', statements: [], cursor: since, cause: 'csvlog_flush_unsettled' }
  const { records, at: to } = fence
  if (to < since) return { kind: 'unattested', reason: 'csvlog_rotated' }
  const trust = pgCsvlogTrustOf(records, { since, to }, superuserRoles)
  switch (trust) {
    case 'non_superuser_complete':
      return readForkStatements(run, journal, since, signal)
    case 'superuser_positive_only': {
      const statements = pgStatementsIn(records, since, to)
      if ('unattested' in statements) return { kind: 'unattested', reason: statements.unattested }
      return { kind: 'positive_only', statements, cursor: to, reason: SUPERUSER_SESSION }
    }
    default:
      return assertNever(trust)
  }
}

/** The journal once it holds the nonce's row (`at`), or `unsettled`: it never came. */
type PgFence =
  | {
      readonly kind: 'settled'
      readonly records: readonly (readonly string[])[]
      readonly at: number
    }
  | { readonly kind: 'unsettled' }

const FENCE_POLL_INTERVAL_MS = 50
/** The port's line in `postmaster.pid`. */
const POSTMASTER_PID_PORT_LINE = 3

/**
 * Dial the clone over its own loopback as a role named by a fresh nonce, and wait for the refusal's row. The refusal is
 * the point, so how the client exits says nothing: only the server's row settles the fence.
 */
async function fencePgJournal(
  run: JournalRun,
  journal: PgJournal,
  signal: AbortSignal,
): Promise<PgFence> {
  const { container, dataDirectory } = journal
  const pidFile = await run(
    ['exec', container, 'cat', posix.join(dataDirectory, 'postmaster.pid')],
    signal,
  )
  const port = pidFile.split('\n')[POSTMASTER_PID_PORT_LINE]?.trim() ?? ''
  const nonce = `kovo_flush_${randomBytes(16).toString('hex')}`
  await Promise.allSettled([
    run(
      [
        // A password for whichever method asks for one: without it the client leaves before the server refuses it.
        ...['exec', '--env', `PGPASSWORD=${nonce}`, container, 'psql', '--no-psqlrc'],
        ...['--no-password', '--host=127.0.0.1', `--port=${port}`, `--username=${nonce}`],
        ...['--dbname=postgres', '--command=SELECT 1'],
      ],
      signal,
    ),
  ])
  const deadline = AbortSignal.timeout(TARGET_LOG_READ_TIMEOUT_MS)
  for (;;) {
    signal.throwIfAborted()
    const { records } = csvRecords(await readCsvlog(run, journal, signal))
    const at = records.findIndex(
      row => row[CSV.userName] === nonce && row[CSV.severity] === 'FATAL',
    )
    if (at >= 0) return { kind: 'settled', records, at }
    if (deadline.aborted) return { kind: 'unsettled' }
    await delay(FENCE_POLL_INTERVAL_MS, undefined, { signal })
  }
}
