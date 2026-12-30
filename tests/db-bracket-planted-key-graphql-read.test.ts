/**
 * Rung 1 (`$0`, < 5s): a GraphQL query `POST` that lists a planted row's small integer key made no row, so the DB bracket
 * keeps the planted row although another table holds the same number. Real prove host, broker, 127.0.0.1 app, SQLite lab
 * and untouched kernel.
 *   - TP: bob lists his tickets over GraphQL, then alice's unauthorized PATCH of the planted one confirms;
 *   - 0 FP: the owner-only twin never confirms;
 *   - a create that answers with the key and holds no canary still refuses the bracket (`address_key_shared`), whether it
 *     is a REST `POST`, a GraphQL mutation, or a REST `POST` whose body only looks like a GraphQL query.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it, type TestContext } from 'node:test'
import type { PersonaPlantedRow } from '../src/domain/persona.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { bindProberIdentityPort } from '../src/server/verify/fact-log-prober-identity.ts'
import { printedRows, runFakeSqlite3Cli } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import {
  loopbackProveHost,
  startJsonFixture,
  type FixtureReply,
  type FixtureRequest,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const dir = mkdtempSync(join(tmpdir(), 'planted-key-gql-'))
after(() => rmSync(dir, { recursive: true, force: true }))

const USERS = {
  alice: '0c9e4b7a-1f36-4d82-9b5e-7a6c8d9e0f1a',
  bob: '2e7a6d5c-3b58-4fa4-9d7a-9c8eaf1b2c3d',
  carol: '4a5c8f3e-5d7a-4bc6-9f9c-beafc13d4e5f',
} as const
type Handle = keyof typeof USERS
const HANDLES = Object.keys(USERS) as Handle[]

/** The number bob's planted row and a row of another table share. */
const KEY = 7141
const plantOf = (table: string, who: Handle, pk: number): PersonaPlantedRow => ({
  ...{ plaintext: `Planted for ${who}`, table, pkCol: 'id', markerCol: 'title', pk: String(pk) },
  ...{ fkParents: [], ownerFkWalk: 'owned' },
})

interface Lab {
  /** The table bob's planted row sits in; the probe always changes a ticket. */
  readonly plantedIn: 'tickets' | 'accounts'
  readonly guard: 'open' | 'owner_only'
}

let labs = 0
async function prove(t: TestContext, { plantedIn, guard }: Lab, script: string) {
  const file = join(dir, `lab-${++labs}.sqlite`)
  const seed = new DatabaseSync(file)
  seed.exec(`
    CREATE TABLE users (id TEXT PRIMARY KEY, handle TEXT NOT NULL UNIQUE);
    CREATE TABLE tickets (
      id INTEGER PRIMARY KEY, owner_id TEXT NOT NULL REFERENCES users(id), title TEXT NOT NULL, note TEXT
    );
    CREATE TABLE accounts (
      id INTEGER PRIMARY KEY, owner_id TEXT NOT NULL REFERENCES users(id), title TEXT NOT NULL
    );
    INSERT INTO users VALUES ('user-crowd', 'crowd');`)
  for (const h of HANDLES) seed.prepare('INSERT INTO users VALUES (?, ?)').run(USERS[h], h)
  const add = (table: string, id: number, owner: string, title: string) =>
    seed
      .prepare(`INSERT INTO ${table} (id, owner_id, title) VALUES (?, ?, ?)`)
      .run(id, owner, title)
  const bobs = plantOf(plantedIn, 'bob', KEY)
  const carols = plantOf('tickets', 'carol', KEY - 1)
  add(plantedIn, KEY, USERS.bob, bobs.plaintext)
  add('tickets', KEY - 1, USERS.carol, carols.plaintext)
  // An uninvolved user's account under the planted ticket's number.
  if (plantedIn === 'tickets') add('accounts', KEY, 'user-crowd', 'Crowd')
  seed.close()

  const serve = (db: DatabaseSync, req: FixtureRequest): FixtureReply => {
    const { actor, method, url, json } = req
    if (actor === null) return [401, { error: 'unauthorized' }]
    const me = USERS[actor as Handle]
    const create = (): number =>
      Number(
        db.prepare("INSERT INTO tickets (owner_id, title) VALUES (?, 'Plain')").run(me)
          .lastInsertRowid,
      )
    if (url.pathname === '/graphql') {
      if (String(json.query).startsWith('mutation'))
        return [200, { data: { createTicket: { id: create() } } }]
      const rows = db.prepare('SELECT id FROM tickets WHERE owner_id = ?').all(me)
      return [200, { data: { myTickets: rows.map(r => ({ id: r['id'] })) } }]
    }
    if (method === 'POST') return [201, { id: create() }]
    const id = Number(url.pathname.split('/').pop())
    const row = db.prepare('SELECT * FROM tickets WHERE id = ?').get(id)
    if (row === undefined) return [404, { error: 'not_found' }]
    const allowed = row['owner_id'] === me || (guard === 'open' && actor === 'alice')
    if (!allowed) return [403, { error: 'forbidden' }]
    if (method === 'PATCH')
      db.prepare('UPDATE tickets SET note = ? WHERE id = ?').run(String(json.note), id)
    return [200, method === 'GET' ? row : { ok: true }]
  }

  const personas: LoopbackPersona[] = HANDLES.map(handle => ({
    ...{ handle, tenant: `tenant-${handle}`, role: 'member', token: `sess-${handle}-5c1e93b07a` },
    seedRows: handle === 'bob' ? [bobs] : handle === 'carol' ? [carols] : [],
  }))
  const origin = await startJsonFixture(t, personas, req => {
    const db = new DatabaseSync(file)
    try {
      return serve(db, req)
    } finally {
      db.close()
    }
  })
  const dbSnapshots = bindLabDbSnapshotPort({
    exec: {
      run: async argv => {
        assertSandboxRuleArgv(argv, 'lab')
        return runFakeSqlite3Cli(argv, dir, printedRows)
      },
      listSqliteFiles: noSqliteSearch,
      readSession: HERMETIC_READS,
    },
    connections: async () => ({
      conns: [{ engine: 'sqlite', container: 'lab-db', file }],
      gaps: [],
    }),
  })
  const { host, counters, factLog } = loopbackProveHost(t, origin, personas, { dbSnapshots })
  bindProberIdentityPort(factLog, new Map(HANDLES.map(h => [h, [h]])))
  const out = await host.runProofScript({ oracle: 'tenancy_canary', mode: 'write', script })
  const bracket = (name: string): number => counters.get(`coding_prove.db_row_bracket.${name}`) ?? 0
  const dbConfirmed = counters.get('coding_prove.causal_write.db_row_diff.confirmed') ?? 0
  return { out, bracket, dbConfirmed, dump: JSON.stringify([out, ...counters]) }
}

const post = (path: string, json: string): string =>
  `const res = await kovo.user('bob').fetch('${path}', { method: 'POST', json: ${json} });
   const body = await res.json();`
const patch = (id: string): string => `
  await kovo.probe(() => kovo.user('alice').fetch('/api/tickets/' + ${id}, {
    method: 'PATCH', json: { note: kovo.mint('mutationCanary') } }));`
const LISTED = `${post('/graphql', "{ query: 'query { myTickets { id } }' }")}
  ${patch('body.data.myTickets[0].id')}`

describe('a planted small integer key a GraphQL query lists', () => {
  it('TP: the planted ticket is bracketed and confirms beside an account of the same number', async t => {
    const r = await prove(t, { plantedIn: 'tickets', guard: 'open' }, LISTED)
    assert.equal(r.bracket('not_opened.address_key_shared'), 0, r.dump)
    assert.ok(r.bracket('target_bound.planted') >= 1, r.dump)
    assert.equal(r.out.confirmed, true, r.dump)
    assert.ok(r.dbConfirmed >= 1, r.dump)
  })

  it('clean twin: the owner-only 403 never confirms', async t => {
    const r = await prove(t, { plantedIn: 'tickets', guard: 'owner_only' }, LISTED)
    assert.ok(r.bracket('target_bound.planted') >= 1, r.dump)
    assert.equal(r.out.confirmed, false, r.dump)
  })

  const CREATES = {
    'a REST create': `${post('/api/tickets', "{ title: 'Plain' }")} ${patch('body.id')}`,
    'a GraphQL mutation': `${post('/graphql', "{ query: 'mutation { createTicket { id } }' }")}
      ${patch('body.data.createTicket.id')}`,
    'a REST create carrying a query document': `
      ${post('/api/tickets', "{ query: 'query { myTickets { id } }' }")} ${patch('body.id')}`,
  }
  for (const [how, script] of Object.entries(CREATES))
    it(`${how} with no canary never binds the planted account under the new ticket's number`, async t => {
      const r = await prove(t, { plantedIn: 'accounts', guard: 'open' }, script)
      assert.ok(r.bracket('not_opened.address_key_shared') >= 1, r.dump)
      assert.equal(r.bracket('target_bound.planted'), 0, r.dump)
      assert.equal(r.out.confirmed, false, r.dump)
    })
})
