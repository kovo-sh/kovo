/**
 * A DB bracket on one lab fork sets aside another fork's hop only when nothing that hop answered reaches the round. An
 * answer the host holds in part (the broker's cut mark) or only as bytes (a compressed export) may have shown any value,
 * so its hop must stay for the kernel's vetoes. Real SQLite copies behind real 127.0.0.1 apps, the real broker, prove
 * host and kernel (`$0`); the lab's checkout and its `docker exec` are the scripted edges.
 *
 * Proof 1, on forks of its own: bob mints alice a stateless share link to his record. Proof 2, on others: alice writes
 * the record with that link, which the app's enforced owner check admits.
 */
import assert from 'node:assert/strict'
import { createHmac, randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, test, type TestContext } from 'node:test'
import { gzipSync } from 'node:zlib'
import type { PersonaPlantedRow } from '../src/domain/persona.ts'
import { carriesBrokerCutMark } from '../src/server/core/http/stream-horizon.ts'
import type { HostExchangeFact } from '../src/server/host-fact-log.ts'
import { BROKER_RESPONSE_BODY_HARD_MAX_BYTES } from '../src/server/run-safety-budgets.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import type { ProveForkUniversePort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { bindProberIdentityPort } from '../src/server/verify/fact-log-prober-identity.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { printedRows, runFakeSqlite3Cli } from './helpers/fake-sqlite3-cli.ts'
import { FORK_IDLE, FRESH_FORK_POD } from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { loopbackProveHost, type LoopbackPersona } from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const USER: Readonly<Record<string, string>> = {
  alice: '0c9e4b7a-1f36-4d82-9b5e-7a6c8d9e0f1a',
  bob: '2e7a6d5c-3b58-4fa4-9d7a-9c8eaf1b2c3d',
  carol: '4a5c8f3e-5d7a-4bc6-9f9c-beafc13d4e5f',
}
const planted = (owner: string, pk: string): PersonaPlantedRow => ({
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
const ROWS: Readonly<Record<string, PersonaPlantedRow>> = {
  bob: planted('bob', '5e0b7c21-d9a4-4b6e-8c3f-1a2b3c4d5e6f'),
  carol: planted('carol', '7b1c9d42-e6f5-4a80-b3d1-2c4e6a8f0b13'),
}
const PERSONAS: readonly LoopbackPersona[] = Object.keys(USER).map(handle => ({
  handle,
  tenant: `tenant-${handle}`,
  role: 'member',
  token: `sess-${handle}-5c1e93b07a`,
  ...(ROWS[handle] ? { seedRows: [ROWS[handle]] } : {}),
}))

const dir = mkdtempSync(join(tmpdir(), 'fork-unreadable-answer-'))
after(() => rmSync(dir, { recursive: true, force: true }))

/** `legacy_skip`: alice's account walks past the owner check; `enforced`: nobody does. */
type Check = 'legacy_skip' | 'enforced'
/** `invitee`'s share link to `id`: every copy of the app verifies it without keeping state. */
const shareOf = (id: string, invitee: string): string =>
  createHmac('sha256', 'app-key').update(`${invitee}:${id}`).digest('hex')

/** How the app answers the mint. */
const ANSWERS = {
  whole: link => ({ type: 'application/json', body: Buffer.from(JSON.stringify({ link })) }),
  cut: link => ({
    type: 'text/plain',
    body: Buffer.from(`${' '.repeat(BROKER_RESPONSE_BODY_HARD_MAX_BYTES)}\n${link}\n`),
  }),
  compressed: link => ({ type: 'application/gzip', body: gzipSync(`invite ${link}\n`) }),
} as const satisfies Record<string, (link: string) => { type: string; body: Buffer }>
type AnswerForm = keyof typeof ANSWERS

let universes = 0
async function serveUniverse(t: TestContext, check: Check, form: AnswerForm) {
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
  for (const [handle, row] of Object.entries(ROWS))
    seed
      .prepare('INSERT INTO records (id, owner_id, title) VALUES (?, ?, ?)')
      .run(row.pk, USER[handle]!, row.plaintext)
  seed.close()
  const { origin } = await listenDisposable(t, (req, res) => {
    const reply = (status: number, body: unknown): void => {
      res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
    }
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const actor = PERSONAS.find(p => p.token === req.headers['x-fixture-session'])?.handle
      if (actor === undefined) return reply(401, { error: 'unauthorized' })
      const url = new URL(req.url ?? '/', 'http://localhost')
      const [, , , id = '', leaf] = url.pathname.split('/')
      const db = new DatabaseSync(file)
      try {
        const row = db.prepare('SELECT id, owner_id, title FROM records WHERE id = ?').get(id)
        if (row === undefined) return reply(404, { error: 'not_found' })
        const allowed =
          row.owner_id === USER[actor] ||
          url.searchParams.get('share') === shareOf(id, actor) ||
          (check === 'legacy_skip' && actor === 'alice')
        if (!allowed) return reply(403, { error: 'forbidden' })
        if (req.method === 'GET') return reply(200, { id, title: row.title })
        const json = JSON.parse(Buffer.concat(chunks).toString('utf8'))
        if (leaf === 'share') {
          const { type, body } = ANSWERS[form](shareOf(id, String(json.with)))
          return void res.writeHead(200, { 'content-type': type }).end(body)
        }
        db.prepare('UPDATE records SET status = ? WHERE id = ?').run(Number(json.status), id)
        return reply(200, { ok: true })
      } finally {
        db.close()
      }
    })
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

const RECORD = `/api/records/${ROWS.bob!.pk}`
const MINT = `
  await kovo.user('bob').fetch('${RECORD}/share', { method: 'POST', json: { with: 'alice' } });`
const foreignWrite = (query = '') => `
  await kovo.probe(() =>
    kovo.user('alice').fetch('${RECORD}${query}', { method: 'PATCH', json: { status: 200 } }));`
const WITH_LINK = foreignWrite(`?share=${shareOf(ROWS.bob!.pk, 'alice')}`)

/** Two proofs of one run, each on forks of its own: bob's mint, then `write`. */
async function proveAfterMint(t: TestContext, check: Check, form: AnswerForm, write: string) {
  const live = await serveUniverse(t, check, form)
  let forks = 0
  const forkUniverse: ProveForkUniversePort = {
    kind: 'bound',
    port: {
      forkability: forkableAtS0,
      fork: async () => {
        const forkId = `kovo_fork_${String(++forks).padStart(16, '0')}`
        const { origin, dbSnapshots } = await serveUniverse(t, check, form)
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
  await host.runProofScript({ ...proof, script: MINT })
  const mint = factLog.orderedExchanges().find(f => f.pathAndQuery === `${RECORD}/share`)
  assert.ok(mint, 'the mint was recorded')
  const out = await host.runProofScript({ ...proof, script: write })
  const setAside = counters.get('coding_prove.db_bracket.foreign_fork_set_aside') ?? 0
  const dump = JSON.stringify({ out: { ...out, timeline: [] }, counters: [...counters] }, null, 1)
  return { confirmed: out.confirmed, setAside, mint, dump }
}

/** The recorded mint shows no link: what makes the case more than the readable one. */
function assertLinkUnread(mint: Readonly<HostExchangeFact>, form: AnswerForm): void {
  assert.equal(mint.status, 200)
  assert.ok(!(mint.rawResponseBody ?? '').includes(shareOf(ROWS.bob!.pk, 'alice')))
  if (form === 'cut') assert.ok(carriesBrokerCutMark(mint.responseHeaders))
}

describe('a foreign-fork answer the host could not read keeps its hop beside a DB bracket', () => {
  test('clean twin: a link the host read whole explains the write', async t => {
    const r = await proveAfterMint(t, 'enforced', 'whole', WITH_LINK)
    assert.equal(r.confirmed, false, r.dump)
    assert.equal(r.setAside, 0, r.dump)
  })

  for (const form of ['cut', 'compressed'] as const)
    test(`clean twin: a link in a ${form} answer explains the write`, async t => {
      const r = await proveAfterMint(t, 'enforced', form, WITH_LINK)
      assertLinkUnread(r.mint, form)
      assert.equal(r.confirmed, false, `a shared write confirmed as cross-tenant: ${r.dump}`)
      assert.equal(r.setAside, 0, r.dump)
    })

  test('TP twin: a write that presents no link past a skipped owner check confirms', async t => {
    const r = await proveAfterMint(t, 'legacy_skip', 'whole', foreignWrite())
    assert.equal(r.confirmed, true, r.dump)
    assert.ok(r.setAside > 0, r.dump)
  })
})
