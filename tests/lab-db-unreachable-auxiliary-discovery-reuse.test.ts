/**
 * A lab whose auxiliary database server never answers, beside the verified app database (Rung 1, hermetic, `$0`, < 5s).
 * The auxiliary MySQL container runs, but its env password no longer opens its initialized volume, so its catalog read
 * fails on every attempt. The app, its SQLite database, the broker, the prove host, the production lab discovery
 * (`discoverKovoLabDbConnections`) and the kernel are real; only the container engine CLI is stood in for.
 *   - TP twin: a former member may still edit another tenant's note. One container listing fails after the app database
 *     was verified: the row bracket's keyed reads need no new listing, so the cross-tenant write still confirms;
 *   - controls: the same write confirms with the auxiliary alone, and with the failed listing alone;
 *   - clean twin: the app writes only its owner's rows, so the same exchanges never confirm;
 *   - decoy: a table no verified database holds still refuses `database_unverified`, naming the auxiliary;
 *   - a located canary needs no new listing; one no verified database holds is looked for again, in a late database too.
 * Synthetic names only.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, test, type TestContext } from 'node:test'
import { labRunIds } from '../src/server/core/ids/lab-ids.ts'
import type { PersonaPlantedRow } from '../src/domain/persona.ts'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { discoverKovoLabDbConnections } from '../src/server/runtime/lab/lab-db-scope-kovo.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { bindProberIdentityPort } from '../src/server/verify/fact-log-prober-identity.ts'
import { printedRows, runFakeSqlite3Cli } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'
import { sqliteFiles } from './helpers/sqlite-archives.ts'
import {
  loopbackProveHost,
  startJsonFixture,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const root = mkdtempSync(join(tmpdir(), 'kovo-aux-db-'))
after(() => rmSync(root, { recursive: true, force: true }))

const RUN = 'run-aux-db'
const APP = 'a'.repeat(64)
const AUX = 'b'.repeat(64)
/** Each principal's user id, and the seeded note it owns (the former member owns none). */
const USERS = {
  principal_a: { user: '2e7a6d5c-3b58-4fa4-9d7a-9c8eaf1b2c3d', note: 7141 },
  principal_b: { user: '0c9e4b7a-1f36-4d82-9b5e-7a6c8d9e0f1a', note: null },
  principal_c: { user: '4a5c8f3e-5d7a-4bc6-9f9c-beafc13d4e5f', note: 7140 },
} as const
type Handle = keyof typeof USERS
const HANDLES = Object.keys(USERS) as Handle[]

const plantOf = (who: Handle, pk: number): PersonaPlantedRow => ({
  ...{ plaintext: `Planted for ${who}`, table: 'notes', pkCol: 'id', markerCol: 'title' },
  ...{ pk: String(pk), fkParents: [], ownerFkWalk: 'owned' },
})
const plantsOf = (who: Handle): PersonaPlantedRow[] => {
  const { note } = USERS[who]
  return note === null ? [] : [plantOf(who, note)]
}

let dbSeq = 0
function seedDb(): string {
  const file = join(root, `app-${++dbSeq}.sqlite`)
  const db = new DatabaseSync(file)
  db.exec(`
    CREATE TABLE users (id TEXT PRIMARY KEY, handle TEXT NOT NULL UNIQUE);
    CREATE TABLE notes (
      id INTEGER PRIMARY KEY, owner_id TEXT NOT NULL REFERENCES users(id), title TEXT NOT NULL, body TEXT
    );`)
  for (const who of HANDLES) {
    db.prepare('INSERT INTO users VALUES (?, ?)').run(USERS[who].user, who)
    for (const { pk, plaintext } of plantsOf(who))
      db.prepare('INSERT INTO notes (id, owner_id, title) VALUES (?, ?, ?)').run(
        Number(pk),
        USERS[who].user,
        plaintext,
      )
  }
  db.close()
  return file
}

interface Lab {
  readonly auxiliary: 'password_stale' | 'none'
  /** The one container listing (`ps`, 1-based) the engine fails; `null`: none. */
  readonly failedListing: number | null
}

/** The container engine CLI over the app container (SQLite) and the auxiliary MySQL one. */
function engineOf(file: string, lab: Lab) {
  const seen = { listings: 0 }
  const exec: DbPlantExecutor = {
    async run(argv) {
      assertSandboxRuleArgv(argv, 'lab')
      if (argv[0] === 'ps') {
        if (++seen.listings === lab.failedListing)
          throw new Error('error during connect: container engine did not respond')
        return lab.auxiliary === 'none' ? `${APP} app \n` : `${APP} app \n${AUX} metrics-db \n`
      }
      if (argv[0] === 'inspect') {
        const isAux = argv.at(-1) === AUX
        const env = isAux
          ? ['MYSQL_DATABASE=metrics', 'MYSQL_USER=svc', 'MYSQL_PASSWORD=rotated-pw']
          : [`DATABASE_URL=sqlite:///${file}`]
        return JSON.stringify([isAux ? '/metrics-db' : '/app', env, '/', [], {}, null, 'none'])
      }
      if (argv.includes(AUX)) {
        // Its server and client binaries run; every login is refused.
        if (argv.at(-1) === '--version' && /^mysqld?$/.test(argv.at(-2)!)) return 'Ver 8.4.0\n'
        throw new Error("ERROR 1045 (28000): Access denied for user 'svc'@'localhost'")
      }
      return runFakeSqlite3Cli(argv, root, printedRows)
    },
    listSqliteFiles: sqliteFiles([file]),
    readSession: HERMETIC_READS,
  }
  const port = bindLabDbSnapshotPort({
    exec,
    connections: s =>
      discoverKovoLabDbConnections(
        exec,
        { kind: 'kovo_lab', labRunId: labRunIds.of(RUN) },
        s,
        new Set(),
      ),
  })
  return { port: port.kind === 'bound' ? port : assert.fail(port.reason), seen }
}

type Guard = 'former_member_writes' | 'owner_only_writes'

/** The notes app: the caller's own list, and an edit by id that answers no note. */
const startApp = (
  t: TestContext,
  file: string,
  guard: Guard,
  personas: readonly LoopbackPersona[],
): Promise<string> =>
  startJsonFixture(t, personas, ({ actor, method, url, json }) => {
    if (actor === null) return [401, { error: 'unauthorized' }]
    const me = USERS[actor as Handle].user
    const db = new DatabaseSync(file)
    try {
      if (url.pathname === '/api/notes')
        return [200, { notes: db.prepare('SELECT id FROM notes WHERE owner_id = ?').all(me) }]
      const id = Number(url.pathname.split('/').pop())
      const row = db.prepare('SELECT * FROM notes WHERE id = ?').get(id)
      if (row === undefined) return [404, { error: 'not_found' }]
      const former = guard === 'former_member_writes' && actor === 'principal_b'
      if (row['owner_id'] !== me && !former) return [403, { error: 'forbidden' }]
      if (method === 'PATCH')
        db.prepare('UPDATE notes SET body = ? WHERE id = ?').run(String(json.body), id)
      return [200, method === 'GET' ? row : { ok: true }]
    } finally {
      db.close()
    }
  })

/** The owner lists its note, then another tenant edits it. */
const CROSS_TENANT_EDIT = `
  const { notes } = await (await kovo.user('principal_a').fetch('/api/notes')).json();
  await kovo.probe(() => kovo.user('principal_b').fetch('/api/notes/' + notes[0].id, {
    method: 'PATCH', json: { body: kovo.mint('mutationCanary') } }));`

async function prove(t: TestContext, guard: Guard, lab: Lab) {
  const file = seedDb()
  const personas = HANDLES.map((handle): LoopbackPersona => ({
    ...{ handle, tenant: `tenant-${handle}`, role: 'member', token: `sess-${handle}-5e1a9c3b7d` },
    seedRows: plantsOf(handle),
  }))
  const origin = await startApp(t, file, guard, personas)
  const { port, seen } = engineOf(file, lab)
  const { host, counters, factLog } = loopbackProveHost(t, origin, personas, { dbSnapshots: port })
  bindProberIdentityPort(factLog, new Map(HANDLES.map(h => [h, [h]])))
  const out = await host.runProofScript({
    oracle: 'tenancy_canary',
    mode: 'write',
    script: CROSS_TENANT_EDIT,
  })
  const reads = [...counters].filter(([k]) => k.includes('.db_row_'))
  return {
    confirmed: out.confirmed,
    why: JSON.stringify({ reason: out.reasonCode, listings: seen.listings, reads }),
  }
}

const SECOND_LISTING = 2
/** Two canaries as the host mints them: only such a token is ever located. */
const CANARY = 'kovo_tc_3f9a1c7e5b2d8064a1f7c93e5d0b4826'
const OTHER_CANARY = 'kovo_tc_84c2e6f01b9d3a75e8042c6fb1d7395a'

describe('an auxiliary database that never answers, beside the verified app database', () => {
  test('control: the cross-tenant write confirms while the engine answers every listing', async t => {
    const r = await prove(t, 'former_member_writes', {
      auxiliary: 'password_stale',
      failedListing: null,
    })
    assert.equal(r.confirmed, true, r.why)
  })

  test('control: without the auxiliary, the engine error costs nothing', async t => {
    const r = await prove(t, 'former_member_writes', {
      auxiliary: 'none',
      failedListing: SECOND_LISTING,
    })
    assert.equal(r.confirmed, true, r.why)
  })

  test('TP twin: one failed listing after the app database was verified still confirms the write', async t => {
    const r = await prove(t, 'former_member_writes', {
      auxiliary: 'password_stale',
      failedListing: SECOND_LISTING,
    })
    assert.equal(r.confirmed, true, r.why)
  })

  test('clean twin: an app that writes only its owner rows never confirms', async t => {
    for (const failedListing of [null, SECOND_LISTING]) {
      const r = await prove(t, 'owner_only_writes', { auxiliary: 'password_stale', failedListing })
      assert.equal(r.confirmed, false, r.why)
    }
  })

  test('decoy: a table no verified database holds refuses, naming the auxiliary', async () => {
    const { port } = engineOf(seedDb(), { auxiliary: 'password_stale', failedListing: null })
    const owner = { principal: 'principal_a', tenant: 'tenant_a' }
    const targets = [{ table: 'invoices', pk: '1', owner }]
    const read = await port.capture(targets, { personas: [] }, AbortSignal.timeout(5_000))
    assert.equal(read.capture.kind, 'refused')
    assert.match(JSON.stringify(read.capture), /database_unverified; mysql: .*Access denied/)
  })

  test('a canary found in the verified database stays found when the next listing fails; a missing one names why', async () => {
    const file = seedDb()
    const db = new DatabaseSync(file)
    db.prepare('UPDATE notes SET title = ? WHERE id = 7141').run(CANARY)
    db.close()
    const { port, seen } = engineOf(file, {
      auxiliary: 'password_stale',
      failedListing: SECOND_LISTING,
    })
    const canary = (plaintext: string) => ({ owner: 'principal_a', plaintext })
    const locate = (...of: string[]) =>
      port.locate(of.map(canary), { personas: [] }, AbortSignal.timeout(5_000))
    const held = { kind: 'row', table: 'notes', pk: '7141', plantIndex: 0 }
    assert.deepEqual(await locate(CANARY), [held])
    assert.deepEqual(await locate(CANARY), [held])
    assert.equal(seen.listings, 1, 'a located canary needs no new listing')
    const [still, missing] = await locate(CANARY, OTHER_CANARY)
    assert.deepEqual(still, held)
    assert.match(JSON.stringify(missing), /database_unverified.*lab_db_discovery_failed/)
  })

  test('a canary that only a late database holds is looked for again, and found', async () => {
    const [notes, late] = [seedDb(), join(root, 'late.sqlite')]
    const exec: DbPlantExecutor = {
      run: async argv => runFakeSqlite3Cli(argv, root, printedRows),
      listSqliteFiles: sqliteFiles([notes, late]),
      readSession: HERMETIC_READS,
    }
    const conns = [late, notes].map(file => ({ engine: 'sqlite', container: APP, file }) as const)
    const port = bindLabDbSnapshotPort({ exec, connections: async () => ({ conns, gaps: [] }) })
    assert.ok(port.kind === 'bound')
    const locate = async () =>
      (
        await port.locate(
          [{ owner: 'principal_a', plaintext: CANARY }],
          { personas: [] },
          AbortSignal.timeout(5_000),
        )
      )[0]
    assert.deepEqual(await locate(), { kind: 'refused', reason: 'row_absent' })
    const db = new DatabaseSync(late)
    db.exec(`CREATE TABLE orders (id INTEGER PRIMARY KEY, title TEXT);
      INSERT INTO orders VALUES (1, '${CANARY}')`)
    db.close()
    assert.deepEqual(await locate(), { kind: 'row', table: 'orders', pk: '1', plantIndex: 1 })
  })
})
