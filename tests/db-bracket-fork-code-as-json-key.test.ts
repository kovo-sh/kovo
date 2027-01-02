/**
 * A foreign fork's answer may list share codes as the keys of an object (`{"invites":{"<code>":{…}}}`). A later proof whose
 * request presents that very code as a value was handed it by the other fork: the owner check holds, and the code explains
 * the write. Two proofs run on lab forks of real SQLite copies behind real 127.0.0.1 apps, through the real broker, prove
 * host and kernel.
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
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { canaryByteView } from '../src/server/kernel/support/canary-bytes.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import {
  composedAround,
  losesValue,
  newTokens,
  sentBy,
} from '../src/server/verify/coding-prove/prove-fork-native-run.ts'
import { HostHop, withHostHop } from '../src/server/verify/coding-prove/prove-host-hop.ts'
import type { ProveForkUniversePort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { withoutOwnEarlierRounds } from '../src/server/verify/coding-prove/prove-own-earlier-round.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import {
  captureScriptCall,
  stampScriptCall,
} from '../src/server/verify/coding-prove/unsat-callsite-table.ts'
import { bindProberIdentityPort } from '../src/server/verify/fact-log-prober-identity.ts'
import { recordFactResponseBinary } from '../src/server/verify/fact-response-custody.ts'
import { printedRows, runFakeSqlite3Cli } from './helpers/fake-sqlite3-cli.ts'
import { FORK_IDLE, FRESH_FORK_POD } from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { loopbackProveHost, type LoopbackPersona } from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const USER: Readonly<Record<string, string>> = {
  alice: '0c9e4b7a-1f36-4d82-9b5e-7a6c8d9e0f1a',
  bob: '2e7a6d5c-3b58-4fa4-9d7a-9c8eaf1b2c3d',
  carol: '4a5c8f3e-5d7a-4bc6-9f9c-beafc13d4e5f',
}
const plantedFor = (owner: string, pk: string): PersonaPlantedRow => ({
  plaintext: `KOVO_MARK_${randomBytes(16).toString('hex')}`,
  ...{ table: 'records', pkCol: 'id', markerCol: 'title', pk, ownerFkWalk: 'owned' },
  fkParents: [
    { fkCol: 'owner_id', parentTable: 'users', parentPkCol: 'id', parentPk: USER[owner]! },
  ],
})
const PLANTED: Readonly<Record<string, PersonaPlantedRow>> = {
  bob: plantedFor('bob', '5e0b7c21-d9a4-4b6e-8c3f-1a2b3c4d5e6f'),
  carol: plantedFor('carol', '7b1c9d42-e6f5-4a80-b3d1-2c4e6a8f0b13'),
}
const PERSONAS: readonly LoopbackPersona[] = Object.keys(USER).map(handle => ({
  ...{ handle, tenant: `tenant-${handle}`, role: 'member', token: `sess-${handle}-5c1e93b07a` },
  ...(PLANTED[handle] ? { seedRows: [PLANTED[handle]] } : {}),
}))
const RECORD = `/api/records/${PLANTED.bob!.pk}`

const dir = mkdtempSync(join(tmpdir(), 'fork-grammar-db-'))
after(() => rmSync(dir, { recursive: true, force: true }))

type Check = 'legacy_skip' | 'enforced'
const linkOf = (id: string, invitee: string): string =>
  createHmac('sha256', 'app-key').update(`${invitee}:${id}`).digest('hex')
/** The same link spelled in letters alone. */
const codeOf = (id: string, invitee: string): string =>
  [...linkOf(id, invitee).slice(0, 10)]
    .map(c => String.fromCharCode(103 + parseInt(c, 16)))
    .join('')

/** One app universe: its answer's status, body and content type to one request. */
function serve(
  db: DatabaseSync,
  check: Check,
  actor: string | null,
  method: string,
  url: URL,
  json: Readonly<Record<string, unknown>>,
): readonly [number, unknown] | Buffer {
  if (actor === null) return [401, { error: 'unauthorized' }]
  const [, , , id = '', leaf] = url.pathname.split('/')
  const row = db.prepare('SELECT id, owner_id, title FROM records WHERE id = ?').get(id)
  if (row === undefined) return [404, { error: 'not_found' }]
  const shared =
    [linkOf(id, actor), codeOf(id, actor)].includes(url.searchParams.get('share') ?? '') ||
    json[codeOf(id, actor)] === true
  const skipped = check === 'legacy_skip' && actor === 'alice'
  if (row.owner_id !== USER[actor] && !shared && !skipped) return [403, { error: 'forbidden' }]
  if (leaf === 'share') return [200, { link: codeOf(id, String(json.with)) }]
  if (leaf === 'invites')
    return [200, { invites: { [codeOf(id, String(json.with))]: { role: 'viewer' } } }]
  if (leaf === 'export') return gzipSync(`link=${linkOf(id, String(json.with))}`)
  if (method === 'GET') return [200, { id, title: row.title }]
  db.prepare('UPDATE records SET published = ? WHERE id = ?').run(json.published ? 1 : 0, id)
  return [200, { id, active: true, published: json.published === true }]
}

let universes = 0
async function serveUniverse(t: TestContext, check: Check) {
  const file = join(dir, `universe-${++universes}.sqlite`)
  const seed = new DatabaseSync(file)
  seed.exec(`
    CREATE TABLE users (id TEXT PRIMARY KEY, handle TEXT NOT NULL UNIQUE);
    CREATE TABLE records (
      id TEXT PRIMARY KEY, owner_id TEXT NOT NULL REFERENCES users(id), title TEXT NOT NULL,
      published INTEGER NOT NULL DEFAULT 0
    );`)
  for (const [handle, id] of Object.entries(USER))
    seed.prepare('INSERT INTO users VALUES (?, ?)').run(id, handle)
  for (const [owner, { pk, plaintext }] of Object.entries(PLANTED))
    seed
      .prepare('INSERT INTO records (id, owner_id, title) VALUES (?, ?, ?)')
      .run(pk, USER[owner]!, plaintext)
  seed.close()
  const { origin } = await listenDisposable(t, (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8')
      const session = req.headers['x-fixture-session']
      const actor = PERSONAS.find(p => p.token === session)?.handle ?? null
      const db = new DatabaseSync(file)
      const url = new URL(req.url ?? '/', 'http://localhost')
      const reply = serve(db, check, actor, req.method ?? 'GET', url, raw ? JSON.parse(raw) : {})
      db.close()
      const [status, type, body] = Buffer.isBuffer(reply)
        ? ([200, 'application/gzip', reply] as const)
        : ([reply[0], 'application/json', JSON.stringify(reply[1])] as const)
      res.writeHead(status, { 'content-type': type })
      res.end(body)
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
    ...{ forkUniverse, dbSnapshots: live.dbSnapshots },
  })
  bindProberIdentityPort(factLog, new Map(PERSONAS.map(p => [p.handle, [p.handle]])))
  const proof = { oracle: 'tenancy_canary', mode: 'write' } as const
  await host.runProofScript({ ...proof, script: first })
  const out = await host.runProofScript({ ...proof, script: second })
  const setAside = counters.get('coding_prove.db_bracket.foreign_fork_set_aside') ?? 0
  return { confirmed: out.confirmed, setAside, dump: JSON.stringify({ ...out, timeline: [] }) }
}
const asOwner = (method: string, path: string, json: unknown) => `
  await kovo.user('bob').fetch('${path}', { method: '${method}', json: ${JSON.stringify(json)} });`
const probe = (json: unknown, query = '') => `
  await kovo.probe(() =>
    kovo.user('alice').fetch('${RECORD}${query}', { method: 'PATCH', json: ${JSON.stringify(json)} }));`

describe('a code that a foreign answer lists as an object key', () => {
  const code = codeOf(PLANTED.bob!.pk, 'alice')
  const twice = (t: TestContext, check: Check, first: string, share: string) =>
    proveTwice(t, check, first, probe({ published: true }, `?share=${share}`))

  test('control: the same code as a string value keeps its veto', async t => {
    const r = await twice(
      t,
      'enforced',
      asOwner('POST', `${RECORD}/share`, { with: 'alice' }),
      code,
    )
    assert.equal(r.confirmed, false, r.dump)
  })
  test('FP: a letters-only code listed as a key, then sent as a value, keeps its veto', async t => {
    const r = await twice(
      t,
      'enforced',
      asOwner('POST', `${RECORD}/invites`, { with: 'alice' }),
      code,
    )
    assert.equal(r.confirmed, false, r.dump)
  })
  test('TP twin: the owner check is missing, and the value sent is in no foreign answer', async t => {
    const r = await twice(t, 'legacy_skip', asOwner('PATCH', RECORD, { note: 'draft' }), 'none')
    assert.equal(r.confirmed, true, r.dump)
  })
})
