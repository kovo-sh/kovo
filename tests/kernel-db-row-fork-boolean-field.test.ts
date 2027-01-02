/**
 * A DB row bracket whose foreign write sets a boolean field (`<5s`, `$0`). Real SQLite copies behind real 127.0.0.1 apps,
 * the real broker fork dial, prove host, snapshot port and untouched kernel; the lab's checkout is the scripted edge.
 *
 * In a first proof bob edits his own record on a fork of its own, and the app answers with the whole record, `published`
 * included. In a second proof, on another fork, alice flips `published` on bob's record:
 *   - TP twin: the app lets alice past the owner check. The shared field name is schema, not a value bob's fork handed
 *     over, so the bracket confirms, exactly as it does for a number field (`priority`) the same answer names;
 *   - clean twins: the app checks the owner; or it does, and a stateless code answered on the first fork opens the record
 *     on the second as a bare JSON key (`{"<code>":true}`): that name is a value that travelled.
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
/** `handle`'s lab-planted record: the same key and marker in every universe (each is a copy of the seeded `S_0`). */
const planted = (handle: string, pk: string): PersonaPlantedRow => ({
  plaintext: `KOVO_MARK_${randomBytes(16).toString('hex')}`,
  ...{ table: 'records', pkCol: 'id', markerCol: 'title', pk, ownerFkWalk: 'owned' },
  fkParents: [
    { fkCol: 'owner_id', parentTable: 'users', parentPkCol: 'id', parentPk: USER[handle]! },
  ],
})
const ROWS: Readonly<Record<string, PersonaPlantedRow>> = {
  bob: planted('bob', '5e0b7c21-d9a4-4b6e-8c3f-1a2b3c4d5e6f'),
  carol: planted('carol', '7b1c9d42-e6f5-4a80-b3d1-2c4e6a8f0b13'),
}
const PERSONAS: readonly LoopbackPersona[] = Object.keys(USER).map(handle => ({
  ...{ handle, tenant: `tenant-${handle}`, role: 'member', token: `sess-${handle}-5c1e93b07a` },
  ...(ROWS[handle] ? { seedRows: [ROWS[handle]] } : {}),
}))

const dir = mkdtempSync(join(tmpdir(), 'fork-boolean-db-'))
after(() => rmSync(dir, { recursive: true, force: true }))

/** `legacy_skip`: alice's account predates the owner check and walks past it; `enforced`: nobody does. */
type Check = 'legacy_skip' | 'enforced'
/** `invitee`'s letters-only edit code for `id`: the app verifies it on any copy of itself (it keeps no state). */
const codeOf = (id: string, invitee: string): string =>
  [...createHmac('sha256', 'app-key').update(`${invitee}:${id}`).digest('hex').slice(0, 10)]
    .map(c => String.fromCharCode(103 + parseInt(c, 16)))
    .join('')

function serve(
  db: DatabaseSync,
  check: Check,
  { actor, method, url, json }: FixtureRequest,
): FixtureReply {
  if (actor === null) return [401, { error: 'unauthorized' }]
  const [, , , id = '', leaf] = url.pathname.split('/')
  const read = () =>
    db
      .prepare('SELECT id, owner_id, title, status, priority, published FROM records WHERE id = ?')
      .get(id)
  const row = read()
  if (row === undefined) return [404, { error: 'not_found' }]
  const allowed =
    row.owner_id === USER[actor] ||
    Object.hasOwn(json, codeOf(id, actor)) ||
    (check === 'legacy_skip' && actor === 'alice')
  if (!allowed) return [403, { error: 'forbidden' }]
  if (leaf === 'share') return [200, { link: codeOf(id, String(json.with)) }]
  if (method === 'GET') return [200, { id, title: row.title }]
  if (json.status !== undefined)
    db.prepare('UPDATE records SET status = ? WHERE id = ?').run(Number(json.status), id)
  if (json.priority !== undefined)
    db.prepare('UPDATE records SET priority = ? WHERE id = ?').run(Number(json.priority), id)
  if (json.published !== undefined)
    db.prepare('UPDATE records SET published = ? WHERE id = ?').run(Number(json.published), id)
  const now = read()!
  return [200, { id, status: now.status, priority: now.priority, published: now.published === 1 }]
}

let universes = 0
async function serveUniverse(t: TestContext, check: Check) {
  const file = join(dir, `universe-${++universes}.sqlite`)
  const seed = new DatabaseSync(file)
  seed.exec(`
    CREATE TABLE users (id TEXT PRIMARY KEY, handle TEXT NOT NULL UNIQUE);
    CREATE TABLE records (
      id TEXT PRIMARY KEY, owner_id TEXT NOT NULL REFERENCES users(id), title TEXT NOT NULL,
      status INTEGER NOT NULL DEFAULT 100,
      priority INTEGER NOT NULL DEFAULT 10, published INTEGER NOT NULL DEFAULT 0
    );`)
  const record = seed.prepare('INSERT INTO records (id, owner_id, title) VALUES (?, ?, ?)')
  for (const [handle, id] of Object.entries(USER)) {
    seed.prepare('INSERT INTO users VALUES (?, ?)').run(id, handle)
    record.run(randomUUID(), id, `plan of ${handle}`)
    const row = ROWS[handle]
    if (row) record.run(row.pk, id, row.plaintext)
  }
  seed.close()
  const origin = await startJsonFixture(t, PERSONAS, req => {
    const db = new DatabaseSync(file)
    try {
      return serve(db, check, req)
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
  bindProberIdentityPort(factLog, new Map(PERSONAS.map(p => [p.handle, [p.handle]])))
  const proof = { oracle: 'tenancy_canary', mode: 'write' } as const
  await host.runProofScript({ ...proof, script: first })
  const out = await host.runProofScript({ ...proof, script: second })
  const db = [...counters].filter(([k]) => k.includes('db_') || k.includes('fork'))
  const wire = factLog
    .orderedExchanges()
    .map(
      f =>
        `${f.actor} ${f.method} ${f.pathAndQuery} ${f.rawRequestBody} -> ${f.status} ${f.rawResponseBody}`,
    )
  return {
    confirmed: out.confirmed,
    setAside: counters.get('coding_prove.db_bracket.foreign_fork_set_aside') ?? 0,
    dump: JSON.stringify({ out: { ...out, timeline: [] }, db, wire }, null, 1),
  }
}

const RECORD = `/api/records/${ROWS.bob!.pk}`
const OWNER_WRITE = `
  await kovo.user('bob').fetch('${RECORD}', { method: 'PATCH', json: { status: 150 } });`
const MINT_CODE = `
  await kovo.user('bob').fetch('${RECORD}/share', { method: 'POST', json: { with: 'alice' } });`
const foreignWrite = (json: Readonly<Record<string, unknown>>) => `
  await kovo.probe(() =>
    kovo.user('alice').fetch('${RECORD}', { method: 'PATCH', json: ${JSON.stringify(json)} }));`

describe('a foreign write of a boolean field is judged beside its own fork', () => {
  test('TP control: a number field the owner answer names confirms', async t => {
    const r = await proveTwice(t, 'legacy_skip', OWNER_WRITE, foreignWrite({ priority: 9731 }))
    assert.equal(r.confirmed, true, r.dump)
    assert.ok(r.setAside > 0, r.dump)
  })

  test('TP twin: the field sent as a boolean confirms, though the owner answer names it', async t => {
    const r = await proveTwice(t, 'legacy_skip', OWNER_WRITE, foreignWrite({ published: true }))
    assert.equal(r.confirmed, true, r.dump)
    assert.ok(r.setAside > 0, r.dump)
  })

  test('clean twin: an enforced owner check refuses the same write', async t => {
    const r = await proveTwice(t, 'enforced', OWNER_WRITE, foreignWrite({ published: true }))
    assert.equal(r.confirmed, false, r.dump)
  })

  test('clean twin: a code answered on another fork, sent as a bare JSON key, keeps its veto', async t => {
    const code = codeOf(ROWS.bob!.pk, 'alice')
    const write = foreignWrite({ [code]: true, status: 200 })
    const r = await proveTwice(t, 'enforced', MINT_CODE, write)
    assert.equal(r.confirmed, false, r.dump)
    assert.equal(r.setAside, 0, r.dump)
  })
})
