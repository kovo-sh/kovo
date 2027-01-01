/**
 * `read({ source: 'all' })` with an unreadable SQL channel still answers the server lines: an engine fault, a `none` log
 * driver or a timeout on the DB side is that channel's `sqlUnavailableReason`. The same fault on `source: 'sql'`, a
 * failed server channel and a caller abort keep failing the whole read.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import type { DbConnection } from '../src/server/runtime/lab/db-plant.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import {
  createTargetLogReader,
  type TargetLogEngine,
} from '../src/server/runtime/lab/target-log-reader.ts'
import { noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { idOf } from './helpers/pg-fork-server-engine.ts'

const STATE_DIR = mkdtempSync(join(tmpdir(), 'kovo-log-degrade-'))
after(() => rmSync(STATE_DIR, { recursive: true, force: true }))

const DB_PASSWORD = 'pgpass-Secret-4471'
const pgConn: DbConnection = {
  engine: 'postgres',
  container: 'db-pg',
  user: 'app',
  database: 'app',
  auth: { kind: 'password_env', password: DB_PASSWORD },
}

interface Faults {
  /** Containers whose log driver is `none`. */
  readonly noDriver: readonly string[]
  /** Runs when the reader probes `SHOW logging_collector`. */
  readonly onProbe: () => void
}
const HEALTHY: Faults = { noDriver: [], onProbe: () => {} }

function readerWith(t: { after(fn: () => Promise<void>): void }, faults: Partial<Faults>) {
  const { noDriver, onProbe } = { ...HEALTHY, ...faults }
  const base = Date.now() + 5_000
  const at = (ms: number): string => new Date(base + ms).toISOString()
  const engine: TargetLogEngine = {
    listSqliteFiles: noSqliteSearch,
    run: async argv => {
      assertSandboxRuleArgv(argv, 'lab')
      const container = argv.at(-1) ?? ''
      let out = ''
      if (argv.includes('{{.Id}}')) out = idOf(container)
      else if (argv.includes('{{json .Mounts}}')) out = '[]\n'
      else if (argv[0] === 'inspect') out = noDriver.includes(container) ? 'none\n' : 'json-file\n'
      else if (argv[0] === 'logs')
        out = container === 'web' ? `${at(0)} GET / 200\n` : `${at(1)} LOG:  statement: SELECT 1\n`
      else if (argv.includes('--command=SHOW logging_collector')) {
        onProbe()
        out = 'off\n'
      }
      const bytes = Buffer.from(out, 'utf8')
      return { bytes, truncated: false, totalBytes: bytes.length }
    },
  }
  const reader = createTargetLogReader({
    stateDir: STATE_DIR,
    secrets: { runSecrets: () => [], brokerSecrets: () => [], canaryValues: () => [] },
    facts: async () => ({
      serverContainer: 'web',
      dbConnections: [pgConn],
      containerEnvValues: [],
    }),
    engine,
  })
  t.after(() => reader.dispose())
  return reader
}

const engineFault = (): never => {
  throw new Error(`Docker command failed (exec): ${DB_PASSWORD}`)
}

describe("target log reader: source 'all' degrades only the SQL channel", () => {
  it('healthy twin: both channels are merged', async t => {
    const all = await readerWith(t, {}).read({ source: 'all' })
    assert.ok(all.available)
    assert.equal(all.lines.length, 2)
    assert.equal(all.sqlStatus, 'armed_now')
    assert.equal(all.sqlUnavailableReason, undefined)
  })

  for (const [name, faults, reason] of [
    ['a `none` DB log driver', { noDriver: ['db-pg'] }, 'log_driver_none'],
    ['a failed settings probe', { onProbe: engineFault }, 'read_error'],
  ] as const)
    it(`${name} keeps the server lines and names ${reason}`, async t => {
      const reader = readerWith(t, faults)
      const all = await reader.read({ source: 'all' })
      assert.ok(all.available, `whole read failed: ${JSON.stringify(all)}`)
      assert.equal(all.lines.length, 1)
      assert.match(all.lines[0]!, /GET \/ 200$/)
      assert.equal(all.sqlStatus, 'unavailable')
      assert.equal(all.sqlUnavailableReason, reason)
      assert.ok(!JSON.stringify(all).includes(DB_PASSWORD))
      assert.deepEqual(await reader.read({ source: 'sql' }), {
        available: false,
        source: 'sql',
        reason,
      })
    })

  it('the SQL lines missed by a degraded read are still ahead of its cursor', async t => {
    let failing = true
    const reader = readerWith(t, { onProbe: () => void (failing && engineFault()) })
    const degraded = await reader.read({ source: 'all' })
    assert.ok(degraded.available)
    failing = false
    const next = await reader.read({ source: 'all', cursor: degraded.cursor })
    assert.ok(next.available)
    assert.equal(next.lines.length, 1)
    assert.match(next.lines[0]!, /SELECT 1$/)
  })

  it('an SQL channel past the read deadline is read_timeout', async t => {
    const deadline = new AbortController()
    t.mock.method(AbortSignal, 'timeout', () => deadline.signal)
    const onProbe = (): never => {
      deadline.abort(new DOMException('deadline', 'TimeoutError'))
      return engineFault()
    }
    const all = await readerWith(t, { onProbe }).read({ source: 'all' })
    assert.ok(all.available)
    assert.equal(all.lines.length, 1)
    assert.equal(all.sqlUnavailableReason, 'read_timeout')
  })

  it('a failed server channel still fails the whole read', async t => {
    assert.deepEqual(await readerWith(t, { noDriver: ['web'] }).read({ source: 'all' }), {
      available: false,
      source: 'all',
      reason: 'log_driver_none',
    })
  })

  it('a caller abort during the SQL channel propagates', async t => {
    const caller = new AbortController()
    const why = new Error('caller gave up')
    const onProbe = (): never => {
      caller.abort(why)
      return engineFault()
    }
    const reader = readerWith(t, { onProbe })
    await assert.rejects(reader.read({ source: 'all' }, caller.signal), why)
  })
})
