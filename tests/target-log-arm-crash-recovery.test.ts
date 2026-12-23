/**
 * Crash-safe statement-log arming (hermetic, < 5s, zero mocks inside the reader): a real child process arms a DB
 * server's statement log and is SIGKILLed before it can restore it. The next process puts the server back, at startup
 * (`LabRunner.recoverOnStartup`) or before it arms the same server. Beside it: `dispose()` against an arm in flight, a
 * failed MySQL arm, and an arm another live reader holds.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { LabRunner } from '../src/server/lab-runner.ts'
import { createTargetLogReader } from '../src/server/runtime/lab/target-log-reader.ts'
import {
  dbServerAnswer,
  FILE_BACKED_DB_ID,
  readDbServer,
  writeDbServer,
  type DbServerState,
  type FileBackedEngine,
} from './helpers/file-backed-db-server.ts'

const CHILD = join(import.meta.dirname, 'helpers', 'target-log-crash-child.ts')
/** A reader that never lets go of a stuck engine call fails the test instead of hanging the suite. */
const HANGS = { timeout: 5_000 }
const UNARMED: DbServerState = {
  ...{ system: 'ddl', running: 'ddl' },
  ...{ generalLog: '0', logOutput: 'FILE', rows: 0 },
}

function lab(t: TestContext, engine: FileBackedEngine, initial: DbServerState = UNARMED) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-arm-crash-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const [file, stateDir] = [join(dir, 'db.json'), join(dir, 'state')]
  writeDbServer(file, initial)
  const ledger = (): string[] => {
    try {
      return readdirSync(join(stateDir, 'sql-log-arms'))
    } catch {
      return []
    }
  }
  return {
    ...{ file, stateDir, ledger },
    server: () => readDbServer(file),
    crash: (dieAt: 'armed' | 'mid_arm') => {
      const child = spawnSync(process.execPath, [CHILD, file, stateDir, engine, dieAt], {
        encoding: 'utf8',
      })
      assert.equal(child.signal, 'SIGKILL', child.stderr)
    },
    /** A fresh process's startup hook over the same engine and state dir. */
    startup: (answer = (argv: readonly string[]) => dbServerAnswer(file, engine, argv)) =>
      new LabRunner({ docker: async argv => answer(argv), stateDir }).recoverOnStartup(),
    reader: (
      answer: (argv: readonly string[]) => string | Promise<string> = argv =>
        dbServerAnswer(file, engine, argv),
    ) =>
      createTargetLogReader({
        secrets: { runSecrets: () => [], brokerSecrets: () => [], canaryValues: () => [] },
        facts: async () => ({
          serverContainer: 'web',
          dbConnections: [
            {
              ...{ engine, container: FILE_BACKED_DB_ID, user: 'app', database: 'app' },
              auth: { kind: 'password_env', password: 'pw-In-Custody' },
            },
          ],
          containerEnvValues: [],
        }),
        engine: {
          run: async argv => {
            const bytes = Buffer.from(await answer(argv), 'utf8')
            return { bytes, truncated: false, totalBytes: bytes.length }
          },
        },
        stateDir,
      }),
  }
}

for (const dieAt of ['armed', 'mid_arm'] as const)
  test(`postgres: a process killed ${dieAt} leaves the log armed; the next startup restores it`, async t => {
    const h = lab(t, 'postgres')
    h.crash(dieAt)
    assert.equal(h.server().system, 'all')
    await h.startup()
    assert.deepEqual(h.server(), UNARMED)
    assert.deepEqual(h.ledger(), [])
  })

test('mysql: startup restores the settings and empties the general_log rows the dead process caused', async t => {
  const h = lab(t, 'mysql')
  h.crash('armed')
  assert.deepEqual(
    [h.server().generalLog, h.server().logOutput],
    ['1', 'TABLE'],
    'the crash left the log armed',
  )
  writeDbServer(h.file, { ...h.server(), rows: 9 })
  await h.startup()
  assert.deepEqual(h.server(), UNARMED)
})

test('mysql: a server restarted since the crash keeps its settings and loses only the residue', async t => {
  const h = lab(t, 'mysql')
  h.crash('armed')
  writeDbServer(h.file, { ...UNARMED, rows: 9 })
  await h.startup()
  assert.deepEqual(h.server(), UNARMED)
})

test('clean twin: a setting the operator changed after the crash is theirs', async t => {
  const h = lab(t, 'postgres')
  h.crash('armed')
  writeDbServer(h.file, { ...UNARMED, system: 'mod', running: 'mod' })
  await h.startup()
  assert.equal(h.server().system, 'mod')
  assert.deepEqual(h.ledger(), [])
})

test('a server that cannot be restored stays ledgered, without its password, for the next startup', async t => {
  const h = lab(t, 'postgres')
  h.crash('armed')
  await h.startup(argv => {
    if (argv[0] === 'exec') throw new Error('container is not running')
    return dbServerAnswer(h.file, 'postgres', argv)
  })
  assert.equal(h.server().system, 'all')
  const [entry = ''] = h.ledger()
  assert.ok(entry.endsWith('.json'), JSON.stringify(h.ledger()))
})

test('the next reader restores a crashed arm before it saves the prior state as its own', async t => {
  const h = lab(t, 'postgres')
  h.crash('armed')
  const reader = h.reader()
  assert.ok((await reader.read({ source: 'sql' })).available)
  const [entry = ''] = h.ledger()
  const record = readFileSync(join(h.stateDir, 'sql-log-arms', entry), 'utf8')
  assert.ok(!record.includes('pw-In-Custody'), record)
  await reader.dispose()
  assert.deepEqual(h.server(), UNARMED)
})

test('a live owner keeps its arm: startup recovery and a second reader both leave it alone', async t => {
  const h = lab(t, 'postgres')
  const [first, second] = [h.reader(), h.reader()]
  assert.ok((await first.read({ source: 'sql' })).available)
  await h.startup()
  assert.equal(h.server().system, 'all')
  const read = await second.read({ source: 'all' })
  assert.ok(read.available, JSON.stringify(read))
  assert.equal(read.sqlUnavailableReason, 'query_log_armed_elsewhere')
  await second.dispose()
  assert.equal(h.server().system, 'all')
  await first.dispose()
  assert.deepEqual(h.server(), UNARMED)
})

test(
  'dispose waits for an arm in flight whose read already gave up, then restores it',
  HANGS,
  async t => {
    const h = lab(t, 'postgres')
    const reached = Promise.withResolvers<void>()
    const release = Promise.withResolvers<void>()
    const reader = h.reader(async argv => {
      if ((argv.at(-1) ?? '').includes("ALTER SYSTEM SET log_statement = 'all'")) {
        reached.resolve()
        await release.promise
      }
      return dbServerAnswer(h.file, 'postgres', argv)
    })
    const caller = new AbortController()
    const read = reader.read({ source: 'sql' }, caller.signal)
    await reached.promise
    caller.abort(new Error('round over'))
    await assert.rejects(read, /round over/)
    const disposing = reader.dispose()
    release.resolve()
    await disposing
    assert.deepEqual(h.server(), UNARMED)
    assert.deepEqual(h.ledger(), [])
    const late = await reader.read({ source: 'sql' })
    assert.equal(late.available, false)
    assert.deepEqual(h.server(), UNARMED, 'a disposed reader never arms again')
  },
)

for (const { name, applied, rows } of [
  { name: 'never took effect: the operator`s rows stay', applied: false, rows: 7 },
  { name: 'took effect after all: its rows go', applied: true, rows: 0 },
])
  test(`mysql: dispose after a failed arm that ${name}`, async t => {
    const h = lab(t, 'mysql', { ...UNARMED, rows: 7 })
    const reader = h.reader(argv => {
      const arm = (argv.at(-1) ?? '').includes("general_log = 'ON'")
      const out = arm && !applied ? '' : dbServerAnswer(h.file, 'mysql', argv)
      if (arm) throw new Error('access denied')
      return out
    })
    const read = await reader.read({ source: 'all' })
    assert.ok(read.available, JSON.stringify(read))
    assert.equal(read.sqlUnavailableReason, 'query_log_arm_failed')
    await reader.dispose()
    assert.deepEqual(h.server(), { ...UNARMED, rows })
  })
