/**
 * `pgConfigArgs` over a scripted SQL client: a fork's clone starts with the settings the live PostgreSQL server runs,
 * never with a config file edit still waiting for its reload. The query itself runs against a real server in
 * `lab-fork-pg-isolation-docker.test.ts`.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { pgConfigArgs } from '../src/server/runtime/lab/lab-fork-pg-config.ts'
import { rowLines } from './helpers/db-row-stream.ts'

const CONF = '/var/lib/postgresql/data/postgresql.conf'

/** One joined row: the file's value, then the running value and its source. */
type FileRow = Readonly<Record<'n' | 'f' | 'v' | 's', string | null>>

async function configArgs(input: {
  readonly readable: 't' | 'f'
  readonly rows: readonly FileRow[]
}): Promise<{ args: string[]; statements: string[] }> {
  const statements: string[] = []
  const args = await pgConfigArgs({
    container: 'app-a-db-1',
    user: 'app',
    run: async () => 'work_mem = 64MB\n',
    sql: async statement => {
      statements.push(statement)
      if (statement.startsWith('SELECT has_table_privilege(')) return `${input.readable}\n`
      if (statement === 'SHOW config_file') return `${CONF}\n`
      if (statement === 'SHOW data_directory') return '/var/lib/postgresql/data\n'
      // Both views' statements select a row's cells in one order of their own.
      const cells = (row: FileRow) =>
        statement.includes('pg_file_settings')
          ? { n: row.n, f: row.f, v: row.v, s: row.s }
          : { n: row.n, v: row.v, s: row.s, f: row.f }
      return rowLines(input.rows.map(cells))
    },
    signal: AbortSignal.timeout(5_000),
  })
  return { args, statements }
}

const superuserArgs = async (...rows: FileRow[]): Promise<string[]> =>
  (await configArgs({ readable: 't', rows })).args

test('a reload-pending ALTER SYSTEM SET yields the running value, not the file value', async () => {
  assert.deepEqual(
    await superuserArgs(
      { n: 'work_mem', f: '64MB', v: '4096', s: 'configuration file' },
      { n: 'statement_timeout', f: '5s', v: '0', s: 'default' },
    ),
    ['-c', 'work_mem=4096', '-c', 'statement_timeout=0'],
  )
})

test('a reload-pending ALTER SYSTEM RESET still yields the running value', async () => {
  const rows = [{ n: 'work_mem', f: null, v: '5120', s: 'configuration file' }]
  const { args, statements } = await configArgs({ readable: 't', rows })
  assert.deepEqual(args, ['-c', 'work_mem=5120'])
  // The files no longer name it: only a join that keeps unmatched `pg_settings` rows can answer it.
  assert.match(
    statements.at(-1) ?? '',
    /FULL JOIN pg_catalog\.pg_settings s .* OR s\.source = 'configuration file' ORDER BY /,
  )
})

test('a custom placeholder absent from pg_settings yields the file value', async () => {
  assert.deepEqual(await superuserArgs({ n: 'app.region', f: "it's, eu", v: null, s: null }), [
    '-c',
    "app.region=it's, eu",
  ])
})

test("a login's own override is never taken for the server's value, and is named", async t => {
  const warned = t.mock.method(console, 'warn', () => undefined)
  assert.deepEqual(
    await superuserArgs(
      { n: 'statement_timeout', f: '30s', v: '0', s: 'user' },
      { n: 'work_mem', f: '4MB', v: '4096', s: 'configuration file' },
    ),
    ['-c', 'work_mem=4096'],
  )
  assert.equal(warned.mock.callCount(), 1)
  assert.match(String(warned.mock.calls[0]?.arguments[0]), /without them: statement_timeout$/)
})

test('without pg_file_settings the running config file settings alone ride along', async t => {
  const warned = t.mock.method(console, 'warn', () => undefined)
  const { args, statements } = await configArgs({
    readable: 'f',
    rows: [
      { n: 'port', v: '5432', s: 'command line', f: null },
      { n: 'work_mem', v: '4096', s: 'configuration file', f: CONF },
    ],
  })
  assert.deepEqual(args, ['-c', 'work_mem=4096'])
  assert.ok(!statements.some(s => s.includes('FROM pg_catalog.pg_file_settings')))
  assert.equal(warned.mock.callCount(), 0, 'nothing was lost')
})
