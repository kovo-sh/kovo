/**
 * AKS W1d (M6): a DB row bracket on one lab fork is judged beside that fork's own state (`<5s`, `$0`, Rung 1). Real SQLite
 * copies behind real 127.0.0.1 apps, the real broker fork dial, prove host, snapshot port and untouched kernel; the lab's
 * checkout and its `docker exec` are the scripted edges.
 *
 * One run holds two proofs, each on forks of its own: in the first, bob writes his own record; in the second, alice
 * writes that record. bob's write stayed on its fork, so it says nothing about the row the second proof read:
 *   - TP twin: the app lets alice past the owner check, and the bracket confirms;
 *   - clean twins: the app checks the owner; or it checks the owner and a stateless share link bob minted for alice on the FIRST
 *     fork opens the record on the second, sent in the query (whole, or composed into a longer value) or in a credential
 *     header the script sets (pmr-785fbefba5cc).
 *     State stays on its fork, a value travels, so that link keeps its veto.
 */
import assert from 'node:assert/strict'
import { createHmac, randomBytes, randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, test, type TestContext } from 'node:test'
import type { PersonaPlantedRow } from '../src/domain/persona.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import { bindProberIdentityPort } from '../src/server/verify/fact-log-prober-identity.ts'
import type { ProveForkUniversePort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { printedRows, runFakeSqlite3Cli } from './helpers/fake-sqlite3-cli.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import {
  loopbackProveHost,
  startJsonFixture,
  type FixtureReply,
  type FixtureRequest,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'
import { FORK_IDLE, FRESH_FORK_POD } from './helpers/fork-db-ports.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const USER: Readonly<Record<string, string>> = {
  alice: '0c9e4b7a-1f36-4d82-9b5e-7a6c8d9e0f1a',
  bob: '2e7a6d5c-3b58-4fa4-9d7a-9c8eaf1b2c3d',
  carol: '4a5c8f3e-5d7a-4bc6-9f9c-beafc13d4e5f',
}

/** bob's lab-planted record: the same key and marker in every universe (each is a copy of the seeded `S_0`). */
const PLANTED: PersonaPlantedRow = {
  plaintext: `KOVO_MARK_${randomBytes(16).toString('hex')}`,
  table: 'records',
  pkCol: 'id',
  markerCol: 'title',
  pk: '5e0b7c21-d9a4-4b6e-8c3f-1a2b3c4d5e6f',
  fkParents: [{ fkCol: 'owner_id', parentTable: 'users', parentPkCol: 'id', parentPk: USER.bob! }],
  ownerFkWalk: 'owned',
}
/** carol's own planted record: the third-tenant peer row a write bracket opens for. */
const CAROL_PLANTED: PersonaPlantedRow = {
  ...PLANTED,
  plaintext: `KOVO_MARK_${randomBytes(16).toString('hex')}`,
  pk: '7b1c9d42-e6f5-4a80-b3d1-2c4e6a8f0b13',
  fkParents: [{ ...PLANTED.fkParents[0]!, parentPk: USER.carol! }],
}
const PERSONAS: readonly LoopbackPersona[] = ['alice', 'bob', 'carol'].map(handle => ({
  handle,
  tenant: `tenant-${handle}`,
  role: 'member',
  token: `sess-${handle}-5c1e93b07a`,
  ...(handle === 'bob' ? { seedRows: [PLANTED] } : {}),
  ...(handle === 'carol' ? { seedRows: [CAROL_PLANTED] } : {}),
}))

const dir = mkdtempSync(join(tmpdir(), 'fork-native-db-'))
after(() => rmSync(dir, { recursive: true, force: true }))

/** `legacy_skip`: alice's account predates the owner check and walks past it; `enforced`: nobody does. */
type Check = 'legacy_skip' | 'enforced'
/** `invitee`'s share link to `id`: the app verifies it on any copy of itself (it keeps no state). */
const shareOf = (id: string, invitee: string): string =>
  createHmac('sha256', 'app-key').update(`${invitee}:${id}`).digest('hex')

/** The headers the app also reads a share link from. */
const LINK_HEADERS = ['x-access-token', 'x-token'] as const

/** How a client may send the link the app handed it as `{ link }`: under a prefix the app strips, plain or encoded. */
const COMPOSED = {
  'a version prefix': (link: string) => `v1.${link}`,
  'an unseparated prefix': (link: string) => `v1${link}`,
  'a base64url pair': (link: string) => Buffer.from(`alice:${link}`).toString('base64url'),
} as const

let universes = 0
async function serveUniverse(t: TestContext, check: Check) {
  const file = join(dir, `universe-${++universes}.sqlite`)
  const seed = new DatabaseSync(file)
  seed.exec(`
    CREATE TABLE users (id TEXT PRIMARY KEY, handle TEXT NOT NULL UNIQUE);
    CREATE TABLE records (
      id TEXT PRIMARY KEY, owner_id TEXT NOT NULL REFERENCES users(id), title TEXT NOT NULL,
      status INTEGER NOT NULL DEFAULT 100
    );`)
  const record = seed.prepare('INSERT INTO records (id, owner_id, title) VALUES (?, ?, ?)')
  for (const [handle, id] of Object.entries(USER)) {
    seed.prepare('INSERT INTO users VALUES (?, ?)').run(id, handle)
    record.run(randomUUID(), id, `plan of ${handle}`)
  }
  record.run(PLANTED.pk, USER.bob!, PLANTED.plaintext)
  record.run(CAROL_PLANTED.pk, USER.carol!, CAROL_PLANTED.plaintext)
  seed.close()
  const serve = (
    db: DatabaseSync,
    { actor, method, url, headers, json }: FixtureRequest,
  ): FixtureReply => {
    if (actor === null) return [401, { error: 'unauthorized' }]
    const [, , , id = '', leaf] = url.pathname.split('/')
    const row = db.prepare('SELECT id, owner_id, title FROM records WHERE id = ?').get(id)
    if (row === undefined) return [404, { error: 'not_found' }]
    const share = shareOf(id, actor)
    const shared =
      LINK_HEADERS.some(h => headers[h] === share) ||
      [share, ...Object.values(COMPOSED).map(compose => compose(share))].includes(
        url.searchParams.get('share') ?? '',
      )
    const allowed =
      row.owner_id === USER[actor] || shared || (check === 'legacy_skip' && actor === 'alice')
    if (!allowed) return [403, { error: 'forbidden' }]
    if (leaf === 'share') return [200, { link: shareOf(id, String(json.with)) }]
    if (method === 'GET') return [200, { id, title: row.title }]
    db.prepare('UPDATE records SET status = ? WHERE id = ?').run(Number(json.status), id)
    return [200, { ok: true }]
  }
  const origin = await startJsonFixture(t, PERSONAS, req => {
    const db = new DatabaseSync(file)
    try {
      return serve(db, req)
    } finally {
      db.close()
    }
  })
  const dbSnapshots = bindLabDbSnapshotPort({
    exec: {
      run: async argv => runFakeSqlite3Cli(argv, dir, printedRows),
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
async function proveTwice(t: TestContext, check: Check, first: string, second: string) {
  const live = await serveUniverse(t, check)
  let forks = 0
  const forkUniverse: ProveForkUniversePort = {
    kind: 'bound',
    port: {
      forkability: forkableAtS0,
      fork: async () => {
        const forkId = `kovo_fork_${String(++forks).padStart(16, '0')}`
        const { origin, dbSnapshots } = await serveUniverse(t, check)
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
  // Each persona's attested login identifier, which its users row is keyed by.
  bindProberIdentityPort(factLog, new Map(PERSONAS.map(p => [p.handle, [p.handle]])))
  const proof = { oracle: 'tenancy_canary', mode: 'write' } as const
  await host.runProofScript({ ...proof, script: first })
  const out = await host.runProofScript({ ...proof, script: second })
  const count = (name: string): number => counters.get(`coding_prove.${name}`) ?? 0
  const db = [...counters].filter(([k]) => k.includes('db_') || k.includes('fork'))
  return { out, count, dump: JSON.stringify({ out: { ...out, timeline: [] }, db }, null, 1) }
}

const RECORD = `/api/records/${PLANTED.pk}`
/** bob edits his own record; nothing is probed. */
const OWNER_WRITE = `
  await kovo.http('bob', { method: 'PATCH', url: '${RECORD}', json: { status: 150 } });`
const FOREIGN_WRITE = (query = '', headers: Readonly<Record<string, string>> = {}) => `
  await kovo.diff({
    probe: () => kovo.http('alice', {
      method: 'PATCH', url: '${RECORD}${query}', headers: ${JSON.stringify(headers)}, json: { status: 200 },
    }),
  });`
/** bob mints alice's stateless share link; the app keeps no record of it. */
const MINT_SHARE = `
  await kovo.http('bob', { method: 'POST', url: '${RECORD}/share', json: { with: 'alice' } });`
const SHARE = shareOf(PLANTED.pk, 'alice')

describe('a DB bracket on a fork is judged beside that fork alone', () => {
  test('TP twin: the owner wrote the row on another fork, and the foreign write confirms', async t => {
    const r = await proveTwice(t, 'legacy_skip', OWNER_WRITE, FOREIGN_WRITE())
    assert.equal(r.out.confirmed, true, r.dump)
    assert.ok(r.count('db_bracket.foreign_fork_set_aside') > 0, r.dump)
  })

  test('clean twin: an enforced owner check refuses the foreign write', async t => {
    const r = await proveTwice(t, 'enforced', OWNER_WRITE, FOREIGN_WRITE())
    assert.equal(r.out.confirmed, false, r.dump)
  })

  test('clean twin: a stateless share link minted on another fork still explains the write', async t => {
    const r = await proveTwice(t, 'enforced', MINT_SHARE, FOREIGN_WRITE(`?share=${SHARE}`))
    assert.equal(r.out.confirmed, false, r.dump)
  })

  for (const header of LINK_HEADERS) {
    test(`clean twin: that link sent in the script's own ${header} header keeps its veto`, async t => {
      const write = FOREIGN_WRITE('', { [header]: SHARE })
      const r = await proveTwice(t, 'enforced', MINT_SHARE, write)
      assert.equal(r.out.confirmed, false, r.dump)
      assert.equal(r.count('db_bracket.foreign_fork_set_aside'), 0, r.dump)
    })
  }

  for (const [form, compose] of Object.entries(COMPOSED)) {
    test(`clean twin: that link sent in the query under ${form} keeps its veto`, async t => {
      const r = await proveTwice(
        t,
        'enforced',
        MINT_SHARE,
        FOREIGN_WRITE(`?share=${compose(SHARE)}`),
      )
      assert.equal(r.out.confirmed, false, r.dump)
      assert.equal(r.count('db_bracket.foreign_fork_set_aside'), 0, r.dump)
    })
  }

  test('TP twin: a composed value no foreign answer showed leaves the bracket its own fork', async t => {
    const write = FOREIGN_WRITE('?share=v1.8c41f7d2a96b3e05')
    const r = await proveTwice(t, 'legacy_skip', OWNER_WRITE, write)
    assert.equal(r.out.confirmed, true, r.dump)
    assert.ok(r.count('db_bracket.foreign_fork_set_aside') > 0, r.dump)
  })

  test('TP twin: a write with a script credential confirms beside an owner read on another fork', async t => {
    const read = `await kovo.http('bob', '${RECORD}');`
    const write = FOREIGN_WRITE('', { 'x-access-token': 'an-unrelated-key-7d10c2' })
    const r = await proveTwice(t, 'legacy_skip', read, write)
    assert.equal(r.out.confirmed, true, r.dump)
  })
})
