/**
 * Three host fixes over real seams (`<5s`, `$0`, Rung 1; the faked edges are the lab's `docker exec`, the clock and the
 * loopback target):
 *   (1) SQLite discovery never lists the fork pool's own orphaned `S_0` / fork copies, so one app database stays one;
 *   (2) a probe's parent-collection read keeps the probe's scoping query, and drops only a pair naming the item;
 *   (3) the owner-create DB span survives a pre read slower than the engine-log read bound, a read that outlasts its
 *       share of the round clock voids the span (never the round), and a forked round still reads no live DB.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it, type TestContext } from 'node:test'
import { newRoleWitnessAttempts } from '../src/server/verify/coding-prove/choreography/role-witness-attempts.ts'
import { TARGET_LOG_READ_TIMEOUT_MS } from '../src/server/core/budgets/run-safety-budgets-lab.ts'
import type { RecordedRequestExchange } from '../src/server/core/ports/recorded-exchange.ts'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { discoverSqliteFiles } from '../src/server/runtime/lab/lab-db-discovery.ts'
import { selectForkDbConnections } from '../src/server/runtime/lab/lab-fork-db-env.ts'
import { labDbConnections } from '../src/server/runtime/lab/lab-db-plant-startup.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import { brokerPreProbeParentWitness } from '../src/server/verify/coding-prove/choreography/families/rbac-witnesses.choreography.ts'
import { snapshotPortOn } from '../src/server/verify/coding-prove/prove-db-universe-port.ts'
import { newSharedRoundForkLedger } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import { slugSafeParentCollectionOf } from '../src/server/verify/coding-prove/choreography/path-parent.ts'
import { dump, prove, type Proved } from './helpers/db-create-binding-harness.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'

const root = mkdtempSync(join(tmpdir(), 'kovo-p37-'))
after(() => rmSync(root, { recursive: true, force: true }))
const signal = new AbortController().signal

describe('(1) SQLite discovery ignores the fork pool scratch copies', () => {
  const S0 = '/data/kovo-s0-0123456789abcdef.sqlite'
  const FORK = '/data/kovo-fork-fedcba9876543210.sqlite'
  /** Not the pool's minted spelling (15 hex digits): an app file, kept. */
  const NEAR_MISS = '/data/kovo-s0-0123456789abcde.sqlite'

  function container(files: readonly string[]): DbPlantExecutor {
    const fs = mkdtempSync(join(root, 'ctr-'))
    mkdirSync(join(fs, 'data'))
    for (const file of files) {
      const db = new DatabaseSync(join(fs, file))
      db.exec('CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)')
      db.close()
    }
    return {
      run: async argv => {
        if (argv[0] === 'ps') return 'ctr-app\n'
        if (argv[0] === 'inspect')
          return JSON.stringify([
            ...['/lab-app-1', [], '/data', [{ Destination: '/data', RW: true }]],
            ...[null, null, 'none'], // no networks, no tmpfs, no `/dev/shm`
          ])
        const host = argv.slice(3).map(a => (a.startsWith('/data') ? join(fs, a) : a))
        if (argv[2] === 'find' || argv[2] === 'od')
          return execFileSync(argv[2], host, { encoding: 'utf8' }).replaceAll(fs, '')
        if (argv[2] === 'sqlite3') return '' // the client probe and an empty catalog
        throw new Error(`unexpected ${argv.join(' ')}`)
      },
      readSession: HERMETIC_READS,
    }
  }
  const scratch = [S0, FORK].flatMap(f => [f, `${f}-wal`, `${f}-shm`, `${f}-journal`])
  const meta = {
    id: 'ctr-app',
    workdir: '/data',
    mounts: [{ destination: '/data', writable: true }],
    ram: { tmpfs: [], shm: 'absent' } as const,
  }

  it('lists the app databases only', async () => {
    const exec = container(['/data/app.sqlite', NEAR_MISS, ...scratch])
    const found = await discoverSqliteFiles(meta, exec, signal)
    assert.ok(found.kind === 'files', JSON.stringify(found))
    assert.deepEqual(found.files, ['/data/app.sqlite', NEAR_MISS])
  })

  it('one app database beside orphaned copies is one connection, never an ambiguous set', async () => {
    const found = await labDbConnections(
      container(['/data/app.sqlite', ...scratch]),
      { kind: 'compose_project', project: 'lab', runtime: 'docker' },
      signal,
    )
    assert.ok(found.kind === 'connections', JSON.stringify(found))
    assert.deepEqual(
      found.conns.map(c => (c.engine === 'sqlite' ? c.file : c.engine)),
      ['/data/app.sqlite'],
    )
    assert.deepEqual(found.unreachable, [])
    assert.equal(selectForkDbConnections(found.conns).kind, 'selected')
  })
})

/** Item URL -> its parent collection, the same in both producers. */
const PARENTS: readonly (readonly [string, string])[] = [
  ['/api/items/42?user=1', '/api/items?user=1'],
  ['/api/items/42?org=a&q=x%20y', '/api/items?org=a&q=x%20y'],
  // A pair whose value is the item's own id names the item, not the collection.
  ['/api/items/42?id=42&org=a', '/api/items?org=a'],
  ['/api/items/42?id=%34%32', '/api/items'],
  ['/api/items/42?', '/api/items'],
  ['/api/items/42', '/api/items'],
]

/** The parent-collection pair a write probe on `item` brokers against a listing that requires its scoping query. */
async function brokeredParent(t: TestContext, item: string, served: (persona: string) => boolean) {
  const hops: string[] = []
  const { origin } = await listenDisposable(t, (req, res) => {
    const persona = String(req.headers['x-persona'])
    const scoped = new URL(req.url ?? '/', 'http://loopback').searchParams.has('org')
    const status = !scoped ? 400 : served(persona) ? 200 : 403
    hops.push(`${persona} ${req.url} ${status}`)
    res.writeHead(status, { 'content-type': 'application/json' }).end('[{"id":"42"}]')
  })
  const out = await brokerPreProbeParentWitness({
    probe: { origin, pathAndQuery: item, actorPersona: 'member' },
    ownerCredKeyOf: () => 'owner',
    observedIdsOf: () => new Set(),
    roundPairs: new Set(),
    attempts: newRoleWitnessAttempts(),
    onCounter: () => {},
    port: {
      kind: 'bound',
      budgetMs: () => 2_000,
      send: async (req, sendSignal): Promise<RecordedRequestExchange> => {
        const res = await fetch(`${origin}${req.pathAndQuery}`, {
          headers: { 'x-persona': req.credKey },
          signal: sendSignal,
        })
        return {
          exchangeId: `x-${hops.length}`,
          origin,
          method: 'GET',
          pathAndQuery: req.pathAndQuery,
          persona: req.credKey,
          requestHeaders: {},
          status: res.status,
          responseHeaders: Object.fromEntries(res.headers.entries()),
          responseBody: await res.text(),
          timestampMs: hops.length,
        }
      },
    },
  })
  return { out, hops }
}

describe('(2) the parent collection keeps the scoping query', () => {
  for (const [item, parent] of PARENTS)
    it(`${item} -> ${parent}`, async t => {
      assert.equal(slugSafeParentCollectionOf(item), parent)
      const { hops } = await brokeredParent(t, item, () => true)
      assert.equal(hops[0]?.split(' ')[1], parent)
    })

  it('no collection above the item is still none', () => {
    for (const path of ['/42?org=a', '/', '/?org=a', '/api/items/42#x'])
      assert.equal(slugSafeParentCollectionOf(path), null, path)
  })

  it('a listing that requires its scope pairs the owner 2xx with the member denial', async t => {
    const item = '/api/items/42?org=a'
    const { out, hops } = await brokeredParent(t, item, p => p === 'owner')
    assert.ok(out.kind === 'brokered', JSON.stringify(out))
    assert.equal(out.memberStatus, 403)
    assert.deepEqual(hops, ['owner /api/items?org=a 200', 'member /api/items?org=a 403'])
  })

  it('clean twin: a listing open to both mints no denial', async t => {
    const { out } = await brokeredParent(t, '/api/items/42?org=a', () => true)
    assert.ok(out.kind === 'brokered', JSON.stringify(out))
    assert.equal(out.memberStatus, 200)
  })
})

/**
 * alice's silent create, then bob's bound read of it (`query`: the probe URL's own; `ownerRead`: one more alice GET;
 * `of`: the collection, `notes` per-owner or `board` a catalog every signed-in user lists).
 */
const scriptOf = (query = '', ownerRead = '/notes', of = 'notes'): string => `
  const { lastId } = await (await kovo.http('principal_b', { method: 'GET', url: '/stats?of=${of}' })).json();
  const id = lastId + 1;
  const c = kovo.mint('victimCanary', { format: 'slug' });
  kovo.bind({ victimSetup: await kovo.http('principal_a', { method: 'POST', url: '/${of}', form: { title: c } }) });
  await kovo.http('principal_a', { method: 'GET', url: '/${of}' });
  await kovo.http('principal_a', { method: 'GET', url: '${ownerRead}' });
  kovo.bind({ probe: await kovo.http('principal_b', { method: 'GET', url: '/${of}/' + id + '${query}' }) });
  kovo.bind({ afterRead: await kovo.http('principal_a', { method: 'GET', url: '/${of}' }) });`
const SPAN = 'coding_prove.db_create_span'
const count = (r: Proved, name: string): number => r.counters.get(`${SPAN}.${name}`) ?? 0

describe('(2) the prober listing refuter under a kept query', () => {
  for (const [query, decided, owner] of [
    ['?view=compact', 'replayed', undefined],
    // An id-shaped value no owner-side custody holds (cache-buster, page number) scopes nothing: the veto is sent.
    ['?_=1703000000', 'replayed', undefined],
    ['?page=7', 'replayed', undefined],
    ['?user=101', 'replayed', undefined],
    // A value alice's own listing served (her note 42) under a query the app ignores: no wire shows it names her scope.
    ['?under=42', 'replayed', '/api/notes'],
  ] as const)
    it(`${query}: ${decided}`, async t => {
      const r = await prove(t, { mode: 'read', twin: 'vulnerable', script: scriptOf(query, owner) })
      const arms = [...r.counters.keys()].filter(k => k.startsWith('coding_prove.prober_listing.'))
      assert.deepEqual(arms, [`coding_prove.prober_listing.${decided}`], dump(r))
      assert.equal(r.out.confirmed, true, dump(r))
    })

  it('clean twin: a catalog post under a cache-buster query sends the veto and never confirms', async t => {
    const script = scriptOf('?_=1703000000', '/board', 'board')
    const r = await prove(t, { mode: 'read', twin: 'vulnerable', script })
    const arms = [...r.counters.keys()].filter(k => k.startsWith('coding_prove.prober_listing.'))
    assert.deepEqual(arms, ['coding_prove.prober_listing.replayed'], dump(r))
    assert.equal(r.out.confirmed, false, dump(r))
  })
})

describe('(3) the owner-create span reads under the round clock', () => {
  it('a pre read slower than the engine-log read bound still seals and confirms', async t => {
    // The clock edge: every timer of at most the log-read bound has run out before the lab DB's first answer.
    const real = AbortSignal.timeout.bind(AbortSignal)
    t.mock.method(AbortSignal, 'timeout', (ms: number) =>
      real(ms <= TARGET_LOG_READ_TIMEOUT_MS ? 1 : ms),
    )
    const r = await prove(t, {
      mode: 'read',
      twin: 'vulnerable',
      script: scriptOf(),
      dbLatencyMs: 5,
    })
    assert.ok(count(r, 'opened') >= 1, dump(r))
    assert.equal(count(r, 'void.pre_read_timeout'), 0, dump(r))
    assert.ok(count(r, 'sealed') >= 1, dump(r))
    assert.equal(r.out.confirmed, true, dump(r))
  })

  it('a pre read that outlasts its share of the round voids the span, not the round', async t => {
    const r = await prove(t, {
      mode: 'read',
      twin: 'vulnerable',
      script: scriptOf(),
      dbLatencyMs: 150,
      roundTimeoutMs: 1_200,
    })
    assert.ok(count(r, 'void.pre_read_timeout') >= 1, dump(r))
    assert.equal(count(r, 'sealed'), 0, dump(r))
    // The round kept the clock it needed: its own wire facts still settle it.
    assert.equal(r.out.confirmed, true, dump(r))
  })

  it('a fork-dialed hop is still handed no live port', () => {
    const counters: string[] = []
    const core = {
      onCounter: (name: string) => void counters.push(name),
      dbSnapshots: bindLabDbSnapshotPort({
        exec: {
          run: () => Promise.reject(new Error('the live DB was read')),
          readSession: HERMETIC_READS,
        },
        connections: async () => ({ conns: [], gaps: [] }),
      }),
    }
    const canonicalOrigin = 'http://127.0.0.1:4201'
    const loopbackOrigin = 'http://127.0.0.1:4202'
    const fork = {
      forkId: 'kovo_fork_1',
      loopbackOrigin,
      canonicalOrigin,
      s0Epoch: null,
      templateId: null,
    }
    const round = { fork: newSharedRoundForkLedger() }
    assert.equal(snapshotPortOn(core, round, { kind: 'fork', role: 'probe', fork }), null)
    assert.deepEqual(counters, ['coding_prove.db_bracket.fork_unbracketed'])
    assert.equal(snapshotPortOn(core, round, { kind: 'canonical' }), core.dbSnapshots)
  })
})
