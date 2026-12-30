/**
 * A DB bracket on one lab fork, judged beside an owner write another fork answered as `{ "record": {...} }` under
 * `/api/records/:id` (`<5s`, `$0`). Real SQLite copies behind real 127.0.0.1 apps, the real broker fork dial, prove
 * host, snapshot port and kernel. The envelope's singular key is the app's schema: it sits inside the plural path
 * segment both hops sent, and hands nothing over.
 *   - TP twin: the app lets alice past the owner check, so her foreign write confirms;
 *   - control: the same app with an envelope key the path does not contain;
 *   - clean twins: the app checks the owner; or it does, and a letters-only share code bob minted on the first fork
 *     explains the write on the second.
 */
import assert from 'node:assert/strict'
import { createHmac, randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, test, type TestContext } from 'node:test'
import type { PersonaPlantedRow } from '../src/domain/persona.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import type { ProveForkUniversePort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { bindProberIdentityPort } from '../src/server/verify/fact-log-prober-identity.ts'
import { printedRows, runFakeSqlite3Cli } from './helpers/fake-sqlite3-cli.ts'
import { FORK_IDLE, FRESH_FORK_POD } from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import {
  loopbackProveHost,
  startJsonFixture,
  type FixtureReply,
  type FixtureRequest,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const USER: Readonly<Record<string, string>> = {
  alice: '0c9e4b7a-1f36-4d82-9b5e-7a6c8d9e0f1a',
  bob: '2e7a6d5c-3b58-4fa4-9d7a-9c8eaf1b2c3d',
  carol: '4a5c8f3e-5d7a-4bc6-9f9c-beafc13d4e5f',
}
const plantedFor = (owner: string, pk: string): PersonaPlantedRow => ({
  plaintext: `KOVO_MARK_${randomBytes(16).toString('hex')}`,
  table: 'records',
  pkCol: 'id',
  markerCol: 'title',
  pk,
  fkParents: [
    { fkCol: 'owner_id', parentTable: 'users', parentPkCol: 'id', parentPk: USER[owner]! },
  ],
  ownerFkWalk: 'owned',
})
const PLANTED: Readonly<Record<string, PersonaPlantedRow>> = {
  bob: plantedFor('bob', '5e0b7c21-d9a4-4b6e-8c3f-1a2b3c4d5e6f'),
  carol: plantedFor('carol', '7b1c9d42-e6f5-4a80-b3d1-2c4e6a8f0b13'),
}
const PERSONAS: readonly LoopbackPersona[] = Object.keys(USER).map(handle => ({
  handle,
  tenant: `tenant-${handle}`,
  role: 'member',
  token: `sess-${handle}-5c1e93b07a`,
  ...(PLANTED[handle] ? { seedRows: [PLANTED[handle]] } : {}),
}))

const dir = mkdtempSync(join(tmpdir(), 'fork-envelope-db-'))
after(() => rmSync(dir, { recursive: true, force: true }))

interface App {
  /** `legacy_skip`: alice's account predates the owner check and walks past it; `enforced`: nobody does. */
  readonly check: 'legacy_skip' | 'enforced'
  /** The key the app wraps a written row in. */
  readonly envelope: string
}

/** `invitee`'s stateless, letters-only share code to `id`. */
const shareOf = (id: string, invitee: string): string =>
  [...createHmac('sha256', 'app-key').update(`${invitee}:${id}`).digest('hex').slice(0, 10)]
    .map(c => String.fromCharCode(103 + parseInt(c, 16)))
    .join('')

function serve(
  db: DatabaseSync,
  { check, envelope }: App,
  { actor, method, url, json }: FixtureRequest,
): FixtureReply {
  if (actor === null) return [401, { error: 'unauthorized' }]
  const [, , , id = '', leaf] = url.pathname.split('/')
  const row = db.prepare('SELECT id, owner_id, title FROM records WHERE id = ?').get(id)
  if (row === undefined) return [404, { error: 'not_found' }]
  const shared = url.searchParams.get('share') === `v1.${shareOf(id, actor)}`
  const skipped = check === 'legacy_skip' && actor === 'alice'
  if (row.owner_id !== USER[actor] && !shared && !skipped) return [403, { error: 'forbidden' }]
  if (leaf === 'share') return [200, { link: shareOf(id, String(json.with)) }]
  if (method === 'GET') return [200, { id, title: row.title }]
  db.prepare('UPDATE records SET status = ? WHERE id = ?').run(Number(json.status), id)
  return [200, { [envelope]: { id, status: Number(json.status) } }]
}

let universes = 0
async function serveUniverse(t: TestContext, app: App) {
  const file = join(dir, `universe-${++universes}.sqlite`)
  const seed = new DatabaseSync(file)
  seed.exec(`
    CREATE TABLE users (id TEXT PRIMARY KEY, handle TEXT NOT NULL UNIQUE);
    CREATE TABLE records (
      id TEXT PRIMARY KEY, owner_id TEXT NOT NULL REFERENCES users(id), title TEXT NOT NULL,
      status INTEGER NOT NULL DEFAULT 100
    );`)
  for (const [handle, id] of Object.entries(USER))
    seed.prepare('INSERT INTO users VALUES (?, ?)').run(id, handle)
  for (const [owner, { pk, plaintext }] of Object.entries(PLANTED))
    seed
      .prepare('INSERT INTO records (id, owner_id, title) VALUES (?, ?, ?)')
      .run(pk, USER[owner]!, plaintext)
  seed.close()
  const origin = await startJsonFixture(t, PERSONAS, req => {
    const db = new DatabaseSync(file)
    try {
      return serve(db, app, req)
    } finally {
      db.close()
    }
  })
  const dbSnapshots = bindLabDbSnapshotPort({
    exec: {
      run: async argv => runFakeSqlite3Cli(argv, dir, printedRows),
      listSqliteFiles: noSqliteSearch,
      readSession: HERMETIC_READS,
    },
    connections: async () => ({
      conns: [{ engine: 'sqlite', container: 'lab-db', file }],
      gaps: [],
    }),
  })
  return { origin, dbSnapshots }
}

/** Two proofs of one run: `first` on forks of its own, then `second` on others. */
async function proveTwice(t: TestContext, app: App, first: string, second: string) {
  const live = await serveUniverse(t, app)
  let forks = 0
  const forkUniverse: ProveForkUniversePort = {
    kind: 'bound',
    port: {
      forkability: forkableAtS0,
      fork: async () => {
        const forkId = `kovo_fork_${String(++forks).padStart(16, '0')}`
        const { origin, dbSnapshots } = await serveUniverse(t, app)
        const pod = { fsSentinel: { kind: 'not_armed' }, ...FRESH_FORK_POD, ...FORK_IDLE } as const
        const fork = { forkId, origin, ...pod, dbSnapshots, dispose: async () => undefined }
        return { kind: 'forked', fork }
      },
    },
  }
  const { host, counters, factLog } = loopbackProveHost(t, live.origin, PERSONAS, {
    forkUniverse,
    dbSnapshots: live.dbSnapshots,
  })
  bindProberIdentityPort(factLog, new Map(PERSONAS.map(p => [p.handle, [p.handle]])))
  const proof = { oracle: 'tenancy_canary', mode: 'write' } as const
  await host.runProofScript({ ...proof, script: first })
  const out = await host.runProofScript({ ...proof, script: second })
  const setAside = counters.get('coding_prove.db_bracket.foreign_fork_set_aside') ?? 0
  const db = [...counters].filter(([k]) => k.includes('db_') || k.includes('fork'))
  const dump = JSON.stringify({ out: { ...out, timeline: [] }, db }, null, 1)
  return { confirmed: out.confirmed, setAside, dump }
}

const RECORD = `/api/records/${PLANTED.bob!.pk}`
const OWNER_WRITE = `
  await kovo.user('bob').fetch('${RECORD}', { method: 'PATCH', json: { status: 150 } });`
const MINT_SHARE = `
  await kovo.user('bob').fetch('${RECORD}/share', { method: 'POST', json: { with: 'alice' } });`
const foreignWrite = (query = '') => `
  await kovo.probe(() =>
    kovo.user('alice').fetch('${RECORD}${query}', { method: 'PATCH', json: { status: 200 } }));`

describe('a singular envelope key under a plural route is no value a foreign fork handed over', () => {
  test('TP twin: the owner write answered { record } on another fork, and the foreign write confirms', async t => {
    const app: App = { check: 'legacy_skip', envelope: 'record' }
    const r = await proveTwice(t, app, OWNER_WRITE, foreignWrite())
    assert.equal(r.confirmed, true, r.dump)
    assert.ok(r.setAside > 0, r.dump)
  })

  test('control: the same flaw confirms under an envelope key the path does not contain', async t => {
    const app: App = { check: 'legacy_skip', envelope: 'entry' }
    const r = await proveTwice(t, app, OWNER_WRITE, foreignWrite())
    assert.equal(r.confirmed, true, r.dump)
    assert.ok(r.setAside > 0, r.dump)
  })

  test('clean twin: an enforced owner check refuses the foreign write', async t => {
    const app: App = { check: 'enforced', envelope: 'record' }
    const r = await proveTwice(t, app, OWNER_WRITE, foreignWrite())
    assert.equal(r.confirmed, false, r.dump)
  })

  test('clean twin: a letters-only share code minted on another fork still explains the write', async t => {
    const app: App = { check: 'enforced', envelope: 'record' }
    const share = shareOf(PLANTED.bob!.pk, 'alice')
    const r = await proveTwice(t, app, MINT_SHARE, foreignWrite(`?share=v1.${share}`))
    assert.equal(r.confirmed, false, r.dump)
    assert.equal(r.setAside, 0, r.dump)
  })
})
