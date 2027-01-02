/**
 * Own-object race twins on an app that also holds tables declaring no primary key (<5s, unmocked loopback:
 * `runProofScript` -> fork twins -> snapshot port over each fork's own SQLite file -> kernel).
 *   - TP: a keyless table neither setup touches, or one both setups change alike (whatever their clocks), leaves the
 *     twins comparable, so a check-then-act wallet still confirms.
 *   - FP: an atomic wallet whose two forks differ only in a keyless row (another limit, a second identical row, an instant
 *     beside `NULL`), or whose id a keyless row held before the setup, stays `twin_state_unbound`.
 *   - A keyless table the host did not read, or a table left out for any other reason, still binds no twin.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it, type TestContext } from 'node:test'
import { labForkIds } from '../src/server/core/ids/lab-ids.ts'
import type { DbConnection } from '../src/server/runtime/lab/db-plant.ts'
import { scopeRowsOf } from '../src/server/runtime/lab/db-row-snapshot.ts'
import type {
  DbScopeRead,
  DbScopeRows,
  DbSnapshotPort,
} from '../src/server/runtime/lab/db-row-snapshot.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import type { LabForkPort } from '../src/server/runtime/lab/lab-fork-coordinator.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { printedRows, runFakeSqlite3Cli } from './helpers/fake-sqlite3-cli.ts'
import {
  boundForkUniverse,
  independentForks,
  pooledFork,
  testForkSql,
  databasesOf,
} from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const dir = mkdtempSync(join(tmpdir(), 'race-twins-keyless-'))
after(() => rmSync(dir, { recursive: true, force: true }))

/** Forks of one round: the one its race is met on, then the burst twin's, then the serial twin's. */
const BURST_FORK = 1
type Twin = 'burst' | 'serial'

/** What one app keeps in its keyless tables. */
interface App {
  readonly name: string
  readonly spend: 'check_then_act' | 'atomic'
  readonly ddl: string
  /** Writes a setup makes beside the wallet it creates. */
  readonly side: (db: DatabaseSync, wallet: string, twin: Twin, nth: number) => void
  /** Extra spending room the keyless rows give one wallet. */
  readonly room: string
  /** The wallet's id: a fresh random one, or one a keyless `S_0` row of the fork already spells. */
  readonly id: 'fresh' | 'held_by_keyless_row'
  readonly reason: 'twin_state_unbound' | null
}
const JOB_LOG = `CREATE TABLE job_log (job TEXT, ran_at TIMESTAMP);
  INSERT INTO job_log VALUES ('sweep', '2026-01-01 00:00:00'), ('sweep', '2026-01-01 00:00:00'), ('mail', NULL);`
const NO_ROOM = 'SELECT 0 AS room WHERE ? IS NOT NULL'
const base = {
  spend: 'atomic',
  ddl: JOB_LOG,
  side: () => {},
  room: NO_ROOM,
  id: 'fresh',
  reason: 'twin_state_unbound',
} as const satisfies Omit<App, 'name'>
const clockOf = (nth: number): string => `2026-01-0${nth + 1} 10:00:00`

const LIMITS = 'CREATE TABLE wallet_limits (wallet_id TEXT, extra INTEGER);'
const LIMIT_ROOM = 'SELECT extra AS room FROM wallet_limits WHERE wallet_id = ?'
const BONUS = `CREATE TABLE bonuses (kind TEXT, extra INTEGER); INSERT INTO bonuses VALUES ('bonus', 10);`
const BONUS_ROOM = 'SELECT sum(extra) - 10 AS room FROM bonuses WHERE ? IS NOT NULL'
const BOOSTS = 'CREATE TABLE boosts (wallet_id TEXT, boosted_at TIMESTAMP);'
const BOOST_ROOM =
  'SELECT CASE WHEN boosted_at IS NULL THEN 0 ELSE 10 END AS room FROM boosts WHERE wallet_id = ?'
const addBonus = (db: DatabaseSync): void => db.exec("INSERT INTO bonuses VALUES ('bonus', 10)")
const addBoost = (db: DatabaseSync, wallet: string, at: string | null): void => {
  db.prepare('INSERT INTO boosts VALUES (?, ?)').run(wallet, at)
}

const APPS: readonly App[] = [
  { ...base, name: 'TP: an untouched keyless table', spend: 'check_then_act', reason: null },
  {
    ...base,
    name: 'TP: equal keyless rows naming each own wallet, written at different instants',
    spend: 'check_then_act',
    ddl: BOOSTS,
    side: (db, wallet, _twin, nth) => addBoost(db, wallet, clockOf(nth)),
    room: BOOST_ROOM,
    reason: null,
  },
  {
    ...base,
    name: 'TP: both setups add the same second identical keyless row',
    spend: 'check_then_act',
    ddl: BONUS,
    side: addBonus,
    room: BONUS_ROOM,
    reason: null,
  },
  {
    ...base,
    name: 'FP: a keyless limit differs per fork',
    ddl: LIMITS,
    side: (db, wallet, twin) => {
      db.prepare('INSERT INTO wallet_limits VALUES (?, ?)').run(wallet, twin === 'burst' ? 10 : 0)
    },
    room: LIMIT_ROOM,
  },
  {
    ...base,
    name: 'FP: only the burst setup adds a second identical keyless row',
    ddl: BONUS,
    side: (db, _wallet, twin) => {
      if (twin === 'burst') addBonus(db)
    },
    room: BONUS_ROOM,
  },
  {
    ...base,
    name: 'FP: a keyless instant beside NULL',
    ddl: BOOSTS,
    side: (db, wallet, twin, nth) => addBoost(db, wallet, twin === 'burst' ? clockOf(nth) : null),
    room: BOOST_ROOM,
  },
  {
    ...base,
    name: 'FP: a keyless row spelled the wallet id before the setup',
    spend: 'check_then_act',
    ddl: 'CREATE TABLE reserved_ids (wallet_id TEXT);',
    id: 'held_by_keyless_row',
  },
]

/** One wallet app over its own SQLite file (`nth`: its fork, 0 first); a wallet holds two spends of 10, its room at most one more. */
async function listenWallets(t: TestContext, app: App, nth: number) {
  const file = join(dir, `wallets-${randomBytes(8).toString('hex')}.sqlite`)
  const db = new DatabaseSync(file)
  t.after(() => db.close())
  db.exec(`CREATE TABLE wallets (id TEXT PRIMARY KEY, balance INTEGER NOT NULL); ${app.ddl}`)
  const newId = (): string => `wallet_${randomBytes(8).toString('hex')}`
  const held = newId()
  if (app.id === 'held_by_keyless_row') db.prepare('INSERT INTO reserved_ids VALUES (?)').run(held)
  const twin: Twin = nth <= BURST_FORK ? 'burst' : 'serial'
  const create = (): string => {
    const id = app.id === 'fresh' ? newId() : held
    db.prepare('INSERT INTO wallets VALUES (?, 20)').run(id)
    app.side(db, id, twin, nth)
    return id
  }
  const { origin } = await listenDisposable(t, (req, res) => {
    const send = (status: number, value: unknown): void => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(value))
    }
    req.resume()
    req.on('end', async () => {
      if (req.url === '/') return send(200, { page: 'home' })
      if (req.method === 'POST' && req.url === '/wallets') return send(201, { id: create() })
      const [, , id = '', action] = (req.url ?? '/').split('/')
      const wallet = db.prepare('SELECT balance FROM wallets WHERE id = ?').get(id)
      if (wallet === undefined) return send(404, { error: 'nf' })
      const balance = Number(wallet['balance'])
      if (action !== 'spend') return send(200, { id, balance })
      const room = Number(db.prepare(app.room).get(id)?.['room'] ?? 0)
      if (balance + room < 10) return send(409, { error: 'exhausted' })
      if (app.spend === 'check_then_act') await new Promise<void>(r => setTimeout(r, 20))
      db.prepare('UPDATE wallets SET balance = balance - 10 WHERE id = ?').run(id)
      return send(200, { ok: true })
    })
  })
  return { origin, file }
}

/** The production snapshot port over SQLite files; only the in-container `sqlite3` CLI is faked. */
const portOver = (connections: readonly DbConnection[]): DbSnapshotPort =>
  bindLabDbSnapshotPort({
    exec: {
      run: async argv => runFakeSqlite3Cli(argv, dir, printedRows),
      listSqliteFiles: noSqliteSearch,
      readSession: HERMETIC_READS,
    },
    connections: async () => ({ conns: [...connections], gaps: [] }),
  })

type Complete = Extract<DbScopeRead, { readonly kind: 'complete' }>
const asRead = (read: Complete): DbScopeRead => read

function walletLab(t: TestContext, app: App, seen: (read: Complete) => DbScopeRead) {
  let forks = 0
  const port: LabForkPort = {
    forkability: forkableAtS0,
    prewarm: async () => ({ kind: 'ready' }),
    fork: independentForks(async () => {
      const forkId = `kovo_fork_${randomBytes(8).toString('hex')}`
      const { origin, file } = await listenWallets(t, app, forks++)
      const container = `kovo-lab-fork-${forkId}`
      const fork = pooledFork(
        {
          forkId: labForkIds.of(forkId),
          backend: 'sqlite_s0',
          origin,
          containerName: container,
          fsSentinel: { kind: 'not_armed' },
          sql: testForkSql({ engine: 'sqlite', container, file }),
        },
        async () => {},
      )
      return { kind: 'forked', fork }
    }),
  }
  return boundForkUniverse(port, fork => {
    const lab = portOver(databasesOf(fork).connections)
    if (lab.kind !== 'bound') return lab
    const streamScope = async (signal: AbortSignal): Promise<DbScopeRows> => {
      const read = await lab.captureScope(signal)
      return scopeRowsOf(read.kind === 'complete' ? seen(read) : read)
    }
    return { ...lab, streamScope }
  })
}

const SCRIPT = `
  await kovo.setup(() => kovo.user('member').fetch('/wallets', { method: 'POST', json: {} }).then(r => r.json()))
  await kovo.probe(w => kovo.sync([0, 1, 2, 3].map(() => () =>
      kovo.user('member').fetch('/wallets/' + w.id + '/spend', { method: 'POST', json: { amount: 10 } }))), {
    observe: w => kovo.user('member').fetch('/wallets/' + w.id),
  })`

async function race(t: TestContext, app: App, seen: (read: Complete) => DbScopeRead = asRead) {
  const live = await listenWallets(t, app, 0)
  const rt = await createSeamScanRuntime({
    target: live.origin,
    personas: {
      member: { tenant: 't1', role: 'member', headers: { authorization: 'Bearer member-1' } },
    },
    forkUniverse: walletLab(t, app, seen),
  })
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({ oracle: 'economic_conservation', script: SCRIPT })
  const dump = JSON.stringify(out)
  assert.ok((rt.counters()['coding_prove.conservation.own_object_twins'] ?? 0) > 0, dump)
  return { confirmed: out.confirmed, reason: out.confirmed ? null : out.reasonCode, dump }
}

describe('own-object race twins beside keyless tables', () => {
  for (const app of APPS)
    it(app.name, async t => {
      const { confirmed, reason, dump } = await race(t, app)
      assert.deepEqual([confirmed, reason], [app.reason === null, app.reason], dump)
    })

  const unreadScopes: readonly (readonly [string, (read: Complete) => DbScopeRead])[] = [
    ['keyless rows the host did not read', read => ({ ...read, keylessByPlant: new Map() })],
    [
      'a table left out for another reason',
      read => ({
        ...read,
        byPlant: new Map(
          [...read.byPlant].map(([at, out]) => {
            if (out.capture.kind !== 'complete') return [at, out] as const
            const omitted = { table: 'wallet_links', reason: 'fk_unwalkable' } as const
            const omittedTables = [...out.capture.omittedTables, omitted]
            return [at, { ...out, capture: { ...out.capture, omittedTables } }] as const
          }),
        ),
      }),
    ],
  ]
  for (const [what, seen] of unreadScopes)
    it(`${what} binds no twin`, async t => {
      const { confirmed, reason, dump } = await race(t, APPS[0]!, seen)
      assert.deepEqual([confirmed, reason], [false, 'twin_state_unbound'], dump)
    })
})

it('a whole-scope read keeps identical keyless rows apart, beside an unchanged keyed read', async t => {
  const { file } = await listenWallets(t, APPS[0]!, 0)
  const port = portOver([{ engine: 'sqlite', container: 'kovo-lab-keyless', file }])
  if (port.kind !== 'bound') return assert.fail(port.kind)
  const signal = AbortSignal.timeout(4_000)
  const read = await port.captureScope(signal)
  if (read.kind !== 'complete') return assert.fail(JSON.stringify(read))
  assert.deepEqual([...read.keylessByPlant.keys()], [...read.byPlant.keys()])
  const [[plantIndex, keyed] = assert.fail('no database read')] = read.byPlant
  assert.deepEqual(keyed.tables, ['wallets'])
  if (keyed.capture.kind !== 'complete') return assert.fail(JSON.stringify(keyed.capture))
  assert.deepEqual(keyed.capture.omittedTables, [{ table: 'job_log', reason: 'no_primary_key' }])
  const jobs = (rows: readonly { readonly table: string }[]): number =>
    rows.filter(r => r.table === 'job_log').length
  assert.equal(jobs(keyed.capture.rows), 0)
  assert.equal(jobs(read.keylessByPlant.get(plantIndex)!), 3)
  const grants = await port.scanGrantRows(plantIndex, signal)
  if (grants.kind !== 'complete') return assert.fail(JSON.stringify(grants))
  assert.equal(jobs(grants.rows), 2, 'the grant scan still reads identical rows as one')
})
