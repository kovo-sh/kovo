/**
 * Council 2 Wave 2 Step-0 fail-closed DB statement-sensor policy (live Docker Step-0 verdict):
 *   - PostgreSQL (non-superuser app role): the cloned server's own `csvlog` journal carries simple statements, prepared
 *     executes (`message` SQL, bound values only in `detail`) and rejected statements (`ERROR` row `query` column); the
 *     clone's argv owns `log_min_error_statement` / `log_parameter_max_length*` and the `S_0` role fence clears every
 *     per-role override of them; any record a superuser role wrote refuses the whole read (a superuser may
 *     `SET log_statement = 'none'`).
 *   - MySQL / MariaDB keep the `kovo-db-tap` wire decoder: a failed binary-protocol prepare leaves no `general_log` row
 *     on any config, while the tap decodes the client's `COM_STMT_PREPARE` before the server answers.
 * Every engine read goes through a recorded in-process executor (the `docker` wire boundary).
 */
import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import { test } from 'node:test'
import { createDbWireDecoder } from '../src/server/runtime/lab/lab-db-wire-codecs.ts'
import {
  clonePgServerArgs,
  pgJournalRoleFenceSql,
  pgStatementJournalArgs,
} from '../src/server/runtime/lab/lab-fork-pg-flags.ts'
import {
  parseMysqlGeneralLog,
  parsePgCsvlog,
  readForkStatements,
} from '../src/server/runtime/lab/lab-fork-statement-journal.ts'

const NO_SIGNAL = new AbortController().signal
const SUPERUSERS = ['postgres']
const STATEMENT_LOGGER = 'exec_simple_query, postgres.c:1'
const EXECUTE_LOGGER = 'exec_execute_message, postgres.c:2'

/** One PostgreSQL 16 `csvlog` row (26 columns), CSV-quoted as the server writes it. */
function pgRow(input: {
  readonly message: string
  readonly location: string
  readonly severity?: string
  readonly user?: string
  readonly detail?: string
  readonly internalQuery?: string
  readonly query?: string
}): string {
  const cols = Array.from({ length: 26 }, () => '')
  cols[0] = '2026-12-24 10:00:00.001 UTC'
  cols[1] = input.user ?? 'app'
  cols[5] = '6763a1.2f'
  cols[11] = input.severity ?? 'LOG'
  cols[13] = input.message
  cols[14] = input.detail ?? ''
  cols[16] = input.internalQuery ?? ''
  cols[19] = input.query ?? ''
  cols[21] = input.location
  return cols.map(c => (c === '' ? '' : `"${c.replace(/"/g, '""')}"`)).join(',')
}
const csv = (rows: readonly string[]): string => `${rows.join('\n')}\n`
const statementsOf = (read: ReturnType<typeof parsePgCsvlog>) =>
  read.kind === 'complete' ? read.statements.map(s => [s.record, s.kind, s.sql]) : read

test('Step-0 fence: the clone owns the error-statement and parameter logging settings; live values never reach it', () => {
  const hostile = [
    ...['-c', 'log_min_error_statement=panic'],
    ...['-c', 'log_parameter_max_length=0'],
    ...['--log-parameter-max-length-on-error=0', '-c', 'work_mem=8MB'],
    ...['-c', 'lc_messages=de_DE.utf8'],
  ]
  const kept = clonePgServerArgs(hostile)
  assert.deepEqual(kept, ['-c', 'work_mem=8MB'], 'only the unrelated live setting rides')
  const journal = pgStatementJournalArgs(
    'log_parameter_max_length\nlog_parameter_max_length_on_error\n',
  )
  for (const owned of [
    'log_min_error_statement=error',
    'log_parameter_max_length=-1',
    'log_parameter_max_length_on_error=-1',
    'log_statement=all',
    'log_error_verbosity=verbose',
    'lc_messages=C',
  ])
    assert.ok(journal.includes(owned), owned)
  const fence = pgJournalRoleFenceSql()
  for (const name of [
    'log_statement',
    'log_error_verbosity',
    'log_min_messages',
    'log_min_error_statement',
    'log_parameter_max_length',
    'log_parameter_max_length_on_error',
    'lc_messages',
  ])
    assert.ok(fence.includes(`'${name}'`), `the role fence resets ${name}`)
  assert.match(fence, /RAISE EXCEPTION/)
})

test('csvlog: simple, prepared (message SQL, detail values) and rejected (ERROR query column) statements', () => {
  const rows = [
    pgRow({ message: "statement: SELECT name FROM t WHERE id = '7'", location: STATEMENT_LOGGER }),
    pgRow({
      message: 'execute S_1: SELECT name FROM t WHERE label = $1',
      detail: "parameters: $1 = 'it''s, \"quoted\"\nacross lines'",
      location: EXECUTE_LOGGER,
    }),
    pgRow({
      message: 'syntax error at or near "FRM"',
      severity: 'ERROR',
      query: "SELECT name FRM t WHERE label = 'a'",
      location: 'scanner_yyerror, scan.l:1241',
    }),
    // A function's nested query fails: the client's own top-level statement is the one journaled.
    pgRow({
      message: 'relation "gone" does not exist',
      severity: 'ERROR',
      internalQuery: 'SELECT * FROM gone',
      query: 'SELECT refresh_report()',
      location: 'parserOpenTable, parse_relation.c:1395',
    }),
    // An error with no active statement (a protocol-level failure) is no statement.
    pgRow({ message: 'unexpected EOF', severity: 'ERROR', location: 'pq_getbyte, pqcomm.c:1' }),
  ]
  const read = parsePgCsvlog(csv(rows), 0, SUPERUSERS)
  assert.deepEqual(statementsOf(read), [
    [0, 'simple', "SELECT name FROM t WHERE id = '7'"],
    [1, 'execute', 'SELECT name FROM t WHERE label = $1'],
    [2, 'failed', "SELECT name FRM t WHERE label = 'a'"],
    [3, 'failed', 'SELECT refresh_report()'],
  ])
  // Clean twin: a bound value (its quote included) never joins the statement text the containment law lexes.
  const statements = read.kind === 'complete' ? read.statements : []
  assert.ok(
    statements.every(s => !s.sql.includes('quoted')),
    'detail never reaches sql',
  )
  assert.equal(read.kind === 'complete' ? read.cursor : -1, 5)
  const unverbose = pgRow({ message: 'x', severity: 'ERROR', query: 'SELEC 1', location: '' })
  assert.deepEqual(parsePgCsvlog(csv([unverbose]), 0, SUPERUSERS), {
    kind: 'unattested',
    reason: 'csvlog_location_absent',
  })
})

test('csvlog: a row in another language refuses the read instead of dropping its statement', () => {
  const app = pgRow({ message: 'statement: SELECT 1', location: STATEMENT_LOGGER })
  const reasonOf = (translated: string) => {
    const read = parsePgCsvlog(csv([app, translated]), 0, SUPERUSERS)
    return read.kind === 'unattested' ? read.reason : read.kind
  }
  const message = 'Anweisung: SELECT 2'
  assert.equal(
    reasonOf(pgRow({ message, location: STATEMENT_LOGGER })),
    'csvlog_message_unreadable',
  )
  assert.equal(
    reasonOf(pgRow({ message: 'Ausführen S_1: SELECT $1', location: EXECUTE_LOGGER })),
    'csvlog_message_unreadable',
  )
  const failed = {
    message: 'Syntaxfehler',
    query: 'SELEC 1',
    location: 'scanner_yyerror, scan.l:1',
  }
  assert.equal(reasonOf(pgRow({ ...failed, severity: 'FEHLER' })), 'csvlog_severity_unreadable')
  // Clean twins: untranslated rows that are no statement leave the read complete.
  assert.equal(
    reasonOf(pgRow({ message: 'duration: 0.041 ms', location: STATEMENT_LOGGER })),
    'complete',
  )
  for (const severity of ['DEBUG', 'INFO', 'NOTICE', 'WARNING'])
    assert.equal(
      reasonOf(pgRow({ message: 'x', severity, location: 'f, f.c:1' })),
      'complete',
      severity,
    )
})

test('csvlog: any superuser-role record refuses the read (the caller keeps the wire tap); roles never read refuse too', () => {
  const app = pgRow({ message: 'statement: SELECT 1', location: STATEMENT_LOGGER })
  const admin = pgRow({
    message: "statement: SET log_statement = 'none'",
    location: STATEMENT_LOGGER,
    user: 'postgres',
  })
  assert.equal(parsePgCsvlog(csv([app]), 0, SUPERUSERS).kind, 'complete')
  const refused = { kind: 'unattested', reason: 'csvlog_superuser_session' }
  assert.deepEqual(parsePgCsvlog(csv([app, admin, app]), 0, SUPERUSERS), refused)
  const authorized = pgRow({
    message: 'connection authorized: user=postgres',
    location: 'PerformAuthentication, postinit.c:1',
    user: 'postgres',
  })
  assert.deepEqual(parsePgCsvlog(csv([authorized, app]), 0, SUPERUSERS), refused)
  // A record before the cursor was consumed by an earlier read; only the new window is judged.
  assert.equal(parsePgCsvlog(csv([admin, app]), 1, SUPERUSERS).kind, 'complete')
  assert.deepEqual(parsePgCsvlog(csv([app]), 0, []), {
    kind: 'unattested',
    reason: 'csvlog_superusers_unread',
  })
})

test('readForkStatements reads the Postgres clone journal under its superuser roles', async () => {
  const calls: string[][] = []
  const admin = pgRow({ message: 'statement: SELECT 1', location: STATEMENT_LOGGER, user: 'root' })
  const run = async (argv: string[]) => (calls.push(argv), csv([admin]))
  const source = {
    kind: 'postgres',
    container: 'kovo-pgfork-a',
    dataDirectory: '/var/lib/postgresql/data',
  } as const
  const asUser = await readForkStatements(
    run,
    { ...source, superuserRoles: ['postgres'] },
    0,
    NO_SIGNAL,
  )
  assert.equal(asUser.kind, 'complete')
  const asAdmin = await readForkStatements(
    run,
    { ...source, superuserRoles: ['root'] },
    0,
    NO_SIGNAL,
  )
  assert.deepEqual(asAdmin, { kind: 'unattested', reason: 'csvlog_superuser_session' })
  assert.deepEqual(calls[0], [
    ...['exec', 'kovo-pgfork-a', 'cat'],
    '/var/lib/postgresql/data/kovo-journal/kovo-statements.csv',
  ])
})

/** One MySQL classic-protocol packet. */
function packet(seq: number, payload: Buffer): Buffer {
  const head = Buffer.alloc(4)
  head.writeUIntLE(payload.length, 0, 3)
  head[3] = seq
  return Buffer.concat([head, payload])
}

/** A protocol-41 handshake response without compression or TLS. */
function handshakeResponse(): Buffer {
  const caps = Buffer.alloc(4)
  caps.writeUInt32LE(0x8 | 0x200 | 0x8000)
  const auth = Buffer.from('0123456789abcdef0123')
  return Buffer.concat([
    caps,
    Buffer.alloc(4),
    Buffer.from([33]),
    Buffer.alloc(23),
    Buffer.from('app\0'),
    Buffer.from([auth.length]),
    auth,
    Buffer.from('appdb\0'),
  ])
}

test('MySQL / MariaDB keep kovo-db-tap: a failed binary prepare leaves no general_log row, the tap still decodes it', () => {
  for (const kept of [
    'src/server/runtime/lab/lab-db-tap-sidecar.ts',
    'src/server/runtime/lab/lab-db-wire-codecs.ts',
  ])
    assert.ok(existsSync(kept), `${kept} stays (Step 0: KEEP_DB_TAP)`)
  const failing = "SELECT name FRM t WHERE label = 'a'"
  const err = Buffer.concat([Buffer.from([0xff, 0x28, 0x04]), Buffer.from('#42000syntax')])
  const decoder = createDbWireDecoder('mysql')
  const events = [
    ...decoder.push('server', packet(0, Buffer.from([10, ...Buffer.from('8.0.46\0')]))),
    ...decoder.push('client', packet(1, handshakeResponse())),
    ...decoder.push('server', packet(2, Buffer.from([0, 0, 0, 2, 0, 0, 0]))),
    ...decoder.push(
      'client',
      packet(0, Buffer.concat([Buffer.from([0x16]), Buffer.from(failing)])),
    ),
    ...decoder.push('server', packet(1, err)),
    ...decoder.end(true),
  ]
  assert.deepEqual(
    events.filter(e => e.protocol === 'mysql' && 'command' in e && e.command === 'stmt_prepare'),
    [{ protocol: 'mysql', command: 'stmt_prepare', sql: failing }],
  )
  // The same window in the server's own `general_log`: the session events only, so no statement at all.
  const hex = (text: string) => Buffer.from(text, 'utf8').toString('hex').toUpperCase()
  const log = `2026-12-24 10:00:00.000001\t12\tConnect\t${hex('app@10.0.0.2 on appdb')}\n`
  const read = parseMysqlGeneralLog(log, 0)
  assert.deepEqual(read.kind === 'complete' ? read.statements : read, [])
})
