/**
 * Live-primary snapshot parity (hermetic, < 5s). A log reader that arms a DB server's statement log puts back exactly
 * what the server held: a stateful engine edge applies every `ALTER SYSTEM` / `SET GLOBAL` / `TRUNCATE` it is sent, and
 * each test compares the server's state before arming and after `dispose()`. Beside it, the PostgreSQL command-line
 * grammar a clone inherits its live server's flags through, and the shared MySQL client probe's abort ownership.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import type { DbConnection } from '../src/server/runtime/lab/db-plant.ts'
import { resolveMysqlFamilyBin } from '../src/server/runtime/lab/db-engine/mysql-mariadb.ts'
import { clonePgServerArgs, pgCtlOptions } from '../src/server/runtime/lab/lab-fork-pg-flags.ts'
import {
  createTargetLogReader,
  type TargetLogEngine,
} from '../src/server/runtime/lab/target-log-reader.ts'
import { idOf } from './helpers/pg-fork-server-engine.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'

const LOG_STATE_DIR = mkdtempSync(join(tmpdir(), 'kovo-log-arms-'))
after(() => rmSync(LOG_STATE_DIR, { recursive: true, force: true }))

const auth = { kind: 'container_local' } as const
const PG: DbConnection = {
  ...{ engine: 'postgres', container: 'db-pg', user: 'app', database: 'app' },
  auth,
}
const MYSQL: DbConnection = {
  ...{ engine: 'mysql', container: 'db-my', user: 'root', database: 'app' },
  auth,
}

function readerOver(conn: DbConnection, answer: (argv: readonly string[]) => string) {
  const engine: TargetLogEngine = {
    listSqliteFiles: noSqliteSearch,
    run: async argv => {
      const out = argv.includes('{{.Id}}')
        ? idOf(conn.container)
        : argv.includes('{{json .Mounts}}')
          ? '[]'
          : answer(argv)
      const bytes = Buffer.from(out, 'utf8')
      return { bytes, truncated: false, totalBytes: bytes.length }
    },
  }
  return createTargetLogReader({
    stateDir: LOG_STATE_DIR,
    secrets: { runSecrets: () => [], brokerSecrets: () => [], canaryValues: () => [] },
    facts: async () => ({
      serverContainer: 'web',
      dbConnections: [conn],
      containerEnvValues: [],
    }),
    engine,
  })
}

/** A PostgreSQL server holding `system` as its `postgresql.auto.conf` `log_statement` (`null`: no such line). */
function pgServer(system: string | null) {
  const server = { system, reloads: 0 }
  const reader = readerOver(PG, argv => {
    if (argv[0] === 'inspect') return 'json-file\n'
    const command = argv.at(-1) ?? ''
    if (command === '--command=SHOW logging_collector') return 'off\n'
    // Kovo's own session silences its statements, so `SHOW` never answers the server's setting.
    if (command === '--command=SHOW log_statement') return 'none\n'
    if (command.includes('FROM pg_file_settings')) return `${server.system ?? ''}\n`
    if (command === '--command=SELECT pg_reload_conf()') server.reloads += 1
    if (command === '--command=ALTER SYSTEM RESET log_statement') server.system = null
    const set = command.split('ALTER SYSTEM SET log_statement = ')[1]
    if (set !== undefined) server.system = set.replaceAll("'", '')
    return ''
  })
  return { server, reader }
}

/** A MySQL server applying each `SET GLOBAL` / `TRUNCATE` in statement order; `rows` counts `mysql.general_log`. */
function mysqlServer(generalLog: string, logOutput: string, rows: number) {
  const server = { generalLog, logOutput, rows }
  const reader = readerOver(MYSQL, argv => {
    if (argv[0] === 'inspect') return JSON.stringify(['/db-my', [], '/', [], {}])
    const sql = (argv.at(-1) ?? '').replace('--execute=', '')
    if (sql.includes('@@GLOBAL.general_log')) return `${server.generalLog}\t${server.logOutput}\n`
    for (const statement of sql.split('; ')) {
      const [name = '', value = ''] = statement.replace('SET GLOBAL ', '').split(' = ')
      if (name === 'general_log') server.generalLog = value === "'ON'" ? '1' : value
      if (name === 'log_output') server.logOutput = value.replaceAll("'", '')
      if (statement === 'TRUNCATE TABLE mysql.general_log') server.rows = 0
    }
    return ''
  })
  return { server, reader }
}

describe('target log reader: dispose restores the prior query-log state', () => {
  for (const prior of ['ddl', 'mod', 'none', null])
    it(`postgres: an ALTER SYSTEM log_statement of ${prior} survives arm + dispose`, async () => {
      const { server, reader } = pgServer(prior)
      const read = await reader.read({ source: 'sql' })
      assert.ok(read.available, JSON.stringify(read))
      assert.deepEqual(server, { system: 'all', reloads: 1 })
      await reader.dispose()
      assert.deepEqual(server, { system: prior, reloads: 2 })
    })

  it('postgres: an unreadable prior value refuses to arm (nothing changed, nothing owed)', async () => {
    const { server, reader } = pgServer('surprise')
    const read = await reader.read({ source: 'all' })
    assert.ok(read.available, JSON.stringify(read))
    assert.equal(read.sqlUnavailableReason, 'postgres_log_settings_unreadable')
    await reader.dispose()
    assert.deepEqual(server, { system: 'surprise', reloads: 0 })
  })

  for (const [generalLog, logOutput] of [
    ['1', 'TABLE'],
    ['0', 'TABLE'],
    ['1', 'FILE,TABLE'],
  ] as const)
    it(`mysql: rows of a pre-existing ${logOutput} log (general_log=${generalLog}) are never truncated`, async () => {
      const { server, reader } = mysqlServer(generalLog, logOutput, 7)
      const read = await reader.read({ source: 'sql' })
      assert.ok(read.available, JSON.stringify(read))
      assert.deepEqual(server, { generalLog: '1', logOutput: 'TABLE', rows: 7 })
      await reader.dispose()
      assert.deepEqual(server, { generalLog, logOutput, rows: 7 })
    })

  it('clean twin: a FILE server gets its settings back and the table Kovo filled is truncated', async () => {
    const { server, reader } = mysqlServer('0', 'FILE', 3)
    assert.ok((await reader.read({ source: 'sql' })).available)
    await reader.dispose()
    assert.deepEqual(server, { generalLog: '0', logOutput: 'FILE', rows: 0 })
  })
})

describe('clonePgServerArgs', () => {
  it('keeps live settings in every option spelling and drops the ones the clone owns', () => {
    assert.deepEqual(
      clonePgServerArgs([
        ...['-D', '/data', '-p5433', '-h', '0.0.0.0'],
        ...[
          '-c',
          'shared_preload_libraries=auto_explain',
          '--max-connections=300',
          '-cwork_mem=8MB',
        ],
        ...['-c', 'Listen_Addresses=10.0.0.5', '--data-directory=/live', '-c', 'port=6000'],
        ...['-c', 'config_file=/etc/pg.conf', '-c', 'ssl=on', '-N', '50', '-iF', '-B64MB'],
      ]),
      [
        ...['-c', 'shared_preload_libraries=auto_explain', '-c', 'max-connections=300'],
        ...['-c', 'work_mem=8MB', '-N', '50', '-F', '-B', '64MB'],
      ],
    )
  })

  it('a non-option argument or a valueless option fails closed', () => {
    assert.throws(() => clonePgServerArgs(['stray']), /is not an option/)
    assert.throws(() => clonePgServerArgs(['-c']), /has no value/)
  })

  it('pgCtlOptions survives the shell pg_ctl runs verbatim', () => {
    const args = ['-c', `log_line_prefix=%m "$HOME" 'q' \\ $(id)`, '-c', "search_path=a, 'b'"]
    const out = execFileSync('sh', ['-c', `printf '%s\\n' ${pgCtlOptions(args)}`], {
      encoding: 'utf8',
    })
    assert.deepEqual(out.trimEnd().split('\n'), args)
  })
})

describe('resolveMysqlFamilyBin abort ownership', () => {
  it('the shared probe stops once its last waiter leaves, and the next caller probes afresh', async () => {
    const signals: AbortSignal[] = []
    let answers = false
    const exec = {
      run: (_argv: readonly string[], signal: AbortSignal): Promise<string> => {
        signals.push(signal)
        if (answers) return Promise.resolve('ok')
        return new Promise((_resolve, reject) =>
          signal.addEventListener('abort', () => reject(signal.reason as Error), { once: true }),
        )
      },
      listSqliteFiles: noSqliteSearch,
      readSession: HERMETIC_READS,
    }
    const [a, b] = [new AbortController(), new AbortController()]
    const first = resolveMysqlFamilyBin(exec, 'db-my', 'mysql', 'client', a.signal)
    const second = resolveMysqlFamilyBin(exec, 'db-my', 'mysql', 'client', b.signal)
    a.abort(new Error('a left'))
    await assert.rejects(first, /a left/)
    assert.deepEqual(
      signals.map(s => s.aborted),
      [false],
    )
    b.abort(new Error('b left'))
    await assert.rejects(second, /b left/)
    assert.equal(signals[0]?.aborted, true)
    answers = true
    const live = new AbortController().signal
    assert.equal(await resolveMysqlFamilyBin(exec, 'db-my', 'mysql', 'client', live), 'mysql')
    assert.equal(signals.length, 2)
  })
})
