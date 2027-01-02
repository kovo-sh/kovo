/**
 * A Postgres app behind a started wire tap also keeps a local SQLite cache, so its run brackets two statement journals.
 * The tap reads the probe's own statement whole; the SQLite statement beside it is one the host sensor could not read
 * (16 KiB or more, or a ring-buffer loss). An unread SQLite statement cannot undo a breakout the Postgres wire witnessed.
 * - TP twin: the host canary leaves its literal on the Postgres wire: confirms, whatever SQLite prepared beside it.
 * - Clean twin: the same traffic with `q` bound or escaped: never confirms.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'

import { runStatementJournalPort } from '../src/server/orchestration/run-session.ts'
import { createDbWireDecoder } from '../src/server/runtime/lab/lab-db-wire-codecs.ts'
import { LabSqliteStatementLog } from '../src/server/runtime/lab/lab-sqlite-statement-log.ts'
import { LabTapStatementLog } from '../src/server/runtime/lab/lab-tap-statement-log.ts'
import { loopbackProveHost, startJsonFixture } from './helpers/universal-prove-loopback.ts'

const ALICE = { handle: 'alice', tenant: 't-a', role: 'member', token: 'sess-alice-tap-sqlite' }
/** `KSB_SQL_BYTES` (`ops/kovo-sensor-bpf/kovo-sensor-bpf.h`): a statement that fills the sensor's buffer reads cut. */
const SENSOR_SQL_BYTES = 16_384
const drained = async () => ({ kind: 'drained' }) as const

const i32 = (n: number): Buffer => {
  const b = Buffer.alloc(4)
  b.writeInt32BE(n)
  return b
}
const pgMessage = (tag: string, body: Buffer): Buffer =>
  Buffer.concat([Buffer.from(tag), i32(body.length + 4), body])
const pgQuery = (sql: string): Buffer => pgMessage('Q', Buffer.from(`${sql}\0`))
/** An unnamed `Parse` with no declared parameter types: a bound value never rides it. */
const pgParse = (sql: string): Buffer => pgMessage('P', Buffer.from(`\0${sql}\0\0\0`))

/** The Postgres client bytes the app writes for one `q`. */
type PgClient = (q: string) => Buffer
const interpolated: PgClient = q => pgQuery(`SELECT id FROM notes WHERE title = '${q}'`)
const bound: PgClient = () => pgParse('SELECT id FROM notes WHERE title = $1')
const escaped: PgClient = q => interpolated(q.replaceAll("'", "''"))

/** What the host sensor reports of the app's unrelated SQLite cache write during one request. */
type SqliteCache = (log: LabSqliteStatementLog) => void
const cacheWrite =
  (rows: number): SqliteCache =>
  log => {
    const row = `('${'c'.repeat(100)}')`
    const sql = Buffer.from(`INSERT INTO cache VALUES ${Array(rows).fill(row).join(',')}`)
    const truncated = sql.length >= SENSOR_SQL_BYTES
    log.observe({ cgroupId: '42', sql: sql.subarray(0, SENSOR_SQL_BYTES), truncated })
  }
const wholeWrite = cacheWrite(1)
const lost: SqliteCache = log => log.gap('sqlite_sensor_lost')

async function prove(t: TestContext, client: PgClient, cache: SqliteCache) {
  const tap = new LabTapStatementLog('postgres', drained)
  const sqlite = new LabSqliteStatementLog(drained, drained)
  const decoder = createDbWireDecoder('postgres')
  const peer = { kind: 'attested', containerId: 'c-app-a', containerName: 'app-a' } as const
  const feed = (side: 'client' | 'server', bytes: Buffer): void => {
    for (const event of decoder.push(side, bytes))
      tap.observe({ event, connectionId: 'conn-1', peer })
  }
  const startup = Buffer.concat([i32(196_608), Buffer.from('user\0app\0database\0appdb\0\0')])
  feed('client', Buffer.concat([i32(startup.length + 4), startup]))
  feed('server', Buffer.concat([pgMessage('R', i32(0)), pgMessage('Z', Buffer.from('I'))]))

  // The reply never shows the query's effect, so only the statement journal can tell the twins apart.
  const origin = await startJsonFixture(t, [ALICE], ({ url }) => {
    cache(sqlite)
    feed('client', client(url.searchParams.get('q') ?? ''))
    return [200, { items: [] }]
  })
  const statementJournal = runStatementJournalPort(
    { statementLogsFor: () => [tap], sqliteStatementLogFor: () => sqlite },
    'run-tap-beside-sqlite',
  )
  const { host, counters } = loopbackProveHost(t, origin, [ALICE], {
    statementJournal,
    ...(cache === wholeWrite ? {} : { sensorFaults: 'injected' }),
  })
  const out = await host.runProofScript({
    oracle: 'query_differential',
    mode: 'sqli_boolean',
    script: `const m = kovo.mint('booleanPair', { baseValue: '7', style: 'single_quote' })
      for (const [role, v] of [['baseline', m.base], ['trueArm', m.trueArm], ['falseArm', m.falseArm]])
        await kovo.control(role, () => kovo.user('alice').fetch('/notes', { query: { q: v } }))`,
  })
  assert.ok((counters.get('coding_prove.query_diff.statement_probe_sent') ?? 0) >= 1)
  return out
}

describe('a breakout the Postgres tap read whole, beside a SQLite journal', () => {
  for (const [name, cache] of [
    ['a SQLite statement the sensor read whole', wholeWrite],
    ['a SQLite statement of 16 KiB or more', cacheWrite(200)],
    ['a SQLite sensor loss', lost],
  ] as const) {
    it(`TP twin: an interpolated Postgres slot confirms beside ${name}`, async t => {
      const out = await prove(t, interpolated, cache)
      assert.equal(out.confirmed, true, JSON.stringify(out))
    })
    for (const [how, client] of [
      ['bound', bound],
      ['escaped', escaped],
    ] as const)
      it(`clean twin: ${how} Postgres input never confirms beside ${name}`, async t => {
        const out = await prove(t, client, cache)
        assert.equal(out.confirmed, false, JSON.stringify(out))
      })
  }
})
