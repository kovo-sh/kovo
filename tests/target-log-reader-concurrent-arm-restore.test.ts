/**
 * Two concurrent first SQL reads on one target log reader arm the DB server once, and `dispose()` leaves its query-log
 * setting exactly as it was before Kovo armed it. Were each read to arm on its own, the second could save Kovo's own
 * `all` as the operator's prior value and "restore" that. The server is the file-backed one (real `ALTER SYSTEM`
 * state); a second prior-state read, should one ever happen, is held until the first arm has changed the setting.
 * Crash recovery of the same prior value: `target-log-arm-crash-recovery.test.ts`.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import type { TestContext } from 'node:test'
import { PRIOR_PG_LOG_STATEMENT_SQL } from '../src/server/runtime/lab/target-log-prior-state.ts'
import { createTargetLogReader } from '../src/server/runtime/lab/target-log-reader.ts'
import {
  dbServerAnswer,
  FILE_BACKED_DB_ID,
  readDbServer,
  writeDbServer,
} from './helpers/file-backed-db-server.ts'
import { noSqliteSearch } from './helpers/hermetic-db-reads.ts'

/** A reader over a fake Postgres whose `postgresql.auto.conf` holds no `log_statement` yet. */
function setup(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-concurrent-arm-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = join(dir, 'db.json')
  writeDbServer(file, {
    ...{ system: null, running: 'none' },
    ...{ generalLog: '0', logOutput: 'FILE', rows: 0 },
  })
  const altered = Promise.withResolvers<void>()
  let priorReads = 0
  let arms = 0
  const reader = createTargetLogReader({
    secrets: { runSecrets: () => [], brokerSecrets: () => [], canaryValues: () => [] },
    facts: async () => ({
      serverContainer: 'web',
      dbConnections: [
        {
          ...{ engine: 'postgres', container: FILE_BACKED_DB_ID, user: 'app', database: 'app' },
          auth: { kind: 'password_env', password: 'pw-In-Custody' },
        },
      ],
      containerEnvValues: [],
    }),
    engine: {
      listSqliteFiles: noSqliteSearch,
      run: async argv => {
        const last = argv.at(-1) ?? ''
        if (last === `--command=${PRIOR_PG_LOG_STATEMENT_SQL}` && ++priorReads === 2)
          await altered.promise
        const bytes = Buffer.from(dbServerAnswer(file, 'postgres', argv), 'utf8')
        if (last === "--command=ALTER SYSTEM SET log_statement = 'all'") {
          arms += 1
          altered.resolve()
        }
        return { bytes, truncated: false, totalBytes: bytes.length }
      },
    },
    stateDir: join(dir, 'state'),
  })
  return { reader, autoConf: () => readDbServer(file).system, arms: () => arms }
}

describe('target log reader: concurrent first SQL reads restore the pre-arm query-log setting', () => {
  it('two concurrent first reads, then dispose(): postgresql.auto.conf holds no log_statement again', async t => {
    const { reader, autoConf, arms } = setup(t)
    const [a, b] = await Promise.all([
      reader.read({ source: 'sql' }),
      reader.read({ source: 'sql' }),
    ])
    assert.ok(a.available && b.available, JSON.stringify([a, b]))
    assert.equal(autoConf(), 'all', 'armed while the reader is live')
    assert.equal(arms(), 1, 'both reads share one arm')
    await reader.dispose()
    assert.equal(
      autoConf(),
      null,
      "dispose() must restore the operator's prior (no system setting), not Kovo's own armed 'all'",
    )
  })

  it("positive control: sequential first + second reads restore 'no system setting' on dispose()", async t => {
    const { reader, autoConf } = setup(t)
    assert.ok((await reader.read({ source: 'sql' })).available)
    assert.ok((await reader.read({ source: 'sql' })).available)
    assert.equal(autoConf(), 'all')
    await reader.dispose()
    assert.equal(autoConf(), null)
  })
})
