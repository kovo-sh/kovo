/**
 * What a counterparty's list shows of a write, and `POST` reads around it (rung 1, `<5s`, `$0`, 127.0.0.1 only):
 *   A. how the lists of one document changed, over two documents;
 *   B. which of those changes two quiet reads before the probe credit to it, over sealed facts;
 *   C. the same behind one `POST` path for every operation;
 *   D. the real prove host: a `POST` read the host attested counts as the readback it is.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, test, type TestContext } from 'node:test'
import { bindForkDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import type { ProveForkUniversePort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import {
  collectionChangeOf,
  vanishedEntryOf,
} from '../src/server/verify/policy-corroboration/collection-delta.ts'
import { readbackDeltaOf } from '../src/server/verify/policy-corroboration/readback-delta.ts'
import { wireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import type { KisFact } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import type { SealedZeroMutationPostRead } from '../src/server/verify/replay/kis-zero-mutation-post-codec.ts'
import { exportSnapshotOf } from './fixtures/c111-open-by-design/timestamped-export-twin.ts'
import { printedRows, runFakeSqlite3Cli } from './helpers/fake-sqlite3-cli.ts'
import { FORK_IDLE, FRESH_FORK_POD } from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import {
  loopbackKisCapture,
  loopbackProveHost,
  startJsonFixture,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const [A, B, C] = ['outline', 'budget', 'summary'].map((name, i) => ({
  id: `doc-${i + 1}`,
  name,
  status: 'open',
})) as [Entry, Entry, Entry]
interface Entry {
  readonly id: string
  readonly name: string
  readonly status: string
}
const list = (...entries: readonly unknown[]) => ({ count: entries.length, entries })

describe('A. how a list changed', () => {
  const kindOf = (was: unknown, now: unknown) => collectionChangeOf(was, now).kind

  test('entries together in one place, whatever that place, with the count that says so', () => {
    for (const now of [list(C, B, A), list(B, C, A), list(B, A, C)])
      assert.equal(kindOf(list(B, A), now), 'inserted')
    for (const now of [list(B, C), list(A, C), list(A, B)])
      assert.equal(kindOf(list(A, B, C), now), 'removed')
    assert.equal(kindOf([A, A], [A, A, A]), 'inserted', 'equal entries are counted')
    assert.equal(kindOf({ total: 57, rows: [A] }, { total: 58, rows: [B, A] }), 'inserted')
  })

  test('an entry deeper than its caller should have let through is a bug of ours, never an empty answer', () => {
    const deep = Array.from({ length: 20 }).reduce<unknown>(child => ({ child }), A)
    const change = collectionChangeOf([B, deep], [deep])
    assert.throws(() => vanishedEntryOf(change, new Set([B.id])), /its document was not checked/)
  })

  test('the same entries in another order', () => {
    assert.equal(kindOf(list(A, B), list(B, A)), 'reordered')
    assert.equal(kindOf([A, A, B], [A, B, B]), 'unexplained', 'not as often')
  })

  test('anything else is unexplained', () => {
    for (const [was, now] of [
      [list(A), list(A)],
      [list(A), { count: 3, entries: [A, B] }],
      [list(A), { count: 2, entries: [A, B], error: 'late' }],
      [list(A), list(B, A, C)],
      [list(A, B), list(B, C, A)],
      [
        { a: [A], b: [B] },
        { a: [A, C], b: [] },
      ],
      [
        { a: [A, B], b: [] },
        { a: [B, A], b: [C] },
      ],
      [list(A, B), [A]],
    ])
      assert.equal(kindOf(was, now), 'unexplained', JSON.stringify([was, now]))
    assert.equal(
      kindOf({ limit: 1, rows: [A] }, { limit: 1, rows: [B, A] }),
      'inserted',
      'no count',
    )
  })
})

const ORIGIN = 'http://app-a.test'
const DRAFTS = '/collections/drafts'
const JSON_TYPE = { 'content-type': 'application/json' }
const FORK = 'kovo_fork_0000000000000001'

const fact = (seq: number, who: string, over: Partial<KisFact>): KisFact => ({
  ...{ exchangeId: `x${seq}`, seq, sentOrder: seq * 2, doneOrder: seq * 2 + 1 },
  ...{ origin: ORIGIN, method: 'GET', path: DRAFTS, status: 200 },
  ...{ actorPersona: who, actorTenant: `team-${who}`, isAnonymous: false },
  ...{ requestHeaders: JSON_TYPE, responseHeaders: JSON_TYPE },
  stateUniverse: { kind: 'fork', forkId: FORK },
  ...over,
})
const post = (path: string, body: unknown): Partial<KisFact> => ({
  ...{ method: 'POST', path, requestBody: JSON.stringify(body) },
})
const shows = (body: unknown): Partial<KisFact> => ({ responseBody: JSON.stringify(body) })
const attested = (f: KisFact): SealedZeroMutationPostRead => ({
  exchangeId: f.exchangeId,
  custody: {
    ...{ kind: 'fork_db_digest', forkId: FORK },
    ...{ preDigest: 'a'.repeat(64), postDigest: 'a'.repeat(64) },
  },
})

interface Round {
  /** What the owner's read sends; a `GET` of the collection by default. */
  readonly read?: Partial<KisFact>
  readonly probe?: Partial<KisFact>
  readonly reader?: string
  /** What the owner's reads show before and after the probe. */
  readonly before: readonly unknown[]
  readonly after: readonly unknown[]
  /** Another exchange between the probe and the reads after it. */
  readonly beside?: Partial<KisFact>
}
/** The effect of one write of `member`, and the leaves it changed, `null` for any effect but a state delta. */
function effectOf({ read = {}, reader = 'owner', before, after: later, beside, ...round }: Round) {
  const views = (from: number, bodies: readonly unknown[]) =>
    bodies.map((body, i) => fact(from + i, reader, { ...read, ...shows(body) }))
  const probe = fact(10, 'member', {
    ...post('/archive/import', { destination: DRAFTS }),
    ...shows({ ok: true }),
    ...round.probe,
  })
  const reads = [...views(1, before), ...views(20, later)]
  const facts = [...reads, probe, ...(beside ? [fact(11, 'owner', beside)] : [])]
  const snapshot = {
    ...exportSnapshotOf(
      facts.toSorted((a, b) => Number(a.seq) - Number(b.seq)),
      probe.exchangeId,
    ),
    ...(read.method === 'POST' ? { zeroMutationPostReads: reads.map(attested) } : {}),
  }
  const effect = wireEffectOf(snapshot, probe)
  const changed = readbackDeltaOf(snapshot, probe)
  assert.equal(effect?.kind, changed === null ? 'served_only' : 'state_delta')
  return changed
}
const entryLeaves = (at: number) => ['id', 'name', 'status'].map(k => `entries.${at}.${k}`)
const twice = (view: unknown) => [view, view]

describe('B. a change of a list two quiet reads show the same', () => {
  test('TP: an entry first, in the middle or last in the collection the probe named', () => {
    for (const [at, now] of [
      [0, list(C, B, A)],
      [1, list(B, C, A)],
      [2, list(B, A, C)],
    ] as const)
      assert.deepEqual(effectOf({ before: twice(list(B, A)), after: [now] }), entryLeaves(at))
  })

  test('TP: an entry gone from the collection the probe named, or the one it named by id', () => {
    const gone = { before: twice(list(A, B)), after: [list(A)] }
    assert.deepEqual(effectOf(gone), entryLeaves(1))
    const byPath = { method: 'DELETE', path: '/documents/doc-2', requestBody: undefined }
    assert.deepEqual(effectOf({ ...gone, probe: byPath }), entryLeaves(1))
    const byBody = post('/documents/remove', { id: 'doc-2' })
    assert.deepEqual(effectOf({ ...gone, probe: byBody }), entryLeaves(1))
  })

  test('TP: the entry the probe named shows another state', () => {
    const closed = { ...B, status: 'closed' }
    const probe = post('/documents/doc-2/finish', {})
    const round = { probe, before: twice(list(A, B)), after: [list(A, closed)] }
    assert.deepEqual(effectOf(round), ['entries.1.status'])
  })

  test('CLEAN: an entry the probe did not name, or only its counter or clock', () => {
    const probe = post('/documents/doc-2/finish', {})
    const from = (b: object, now: object) =>
      effectOf({ probe, before: twice(list(A, b)), after: [list(A, now)] })
    assert.equal(from({ ...B, views: 3 }, { ...B, views: 4 }), null)
    const [t1, t2] = ['2026-01-01T10:00:00Z', '2026-01-01T10:05:00Z']
    assert.equal(from({ ...B, seen: t1 }, { ...B, seen: t2 }), null)
    const other = { ...A, status: 'closed' }
    assert.equal(effectOf({ probe, before: twice(list(A, B)), after: [list(other, B)] }), null)
    assert.equal(effectOf({ probe, before: twice(list(A, B)), after: [list(B)] }), null, 'gone')
  })

  test('CLEAN: two reads before the probe that differ, or only one', () => {
    const grown = [list(C, B, A)]
    assert.equal(effectOf({ before: [list(A), list(B, A)], after: grown }), null)
    assert.equal(effectOf({ before: [list(A, B), list(B, A)], after: grown }), null)
    assert.equal(effectOf({ before: [list(B, A)], after: grown }), null)
    assert.equal(effectOf({ before: [list(A, B, C), list(A, B)], after: [list(A)] }), null)
  })

  test('CLEAN: another order, even where the probe sent a value that moved or named the list', () => {
    const order = { before: twice(list(A, B)), after: [list(B, A)] }
    assert.equal(effectOf(order), null)
    const sent = post(DRAFTS, { name: B.name })
    assert.equal(effectOf({ ...order, probe: sent }), null)
    const renamed = { before: twice(list(A, B)), after: [list(A, { ...B, name: 'plan' })] }
    const rename = post(DRAFTS, { name: 'plan' })
    assert.deepEqual(effectOf({ ...renamed, probe: rename }), ['.entries#1.name'], 'the TP twin')
  })

  describe('a new order the probe sent to the object', () => {
    const BOARD = '/boards/board-7'
    const board = (...entries: readonly unknown[]) => ({ title: 'plan', entries })
    const put = (body: unknown) => ({ ...post(BOARD, body), method: 'PUT' })
    const round = {
      read: { path: BOARD },
      probe: put(board(B, A)),
      before: twice(board(A, B)),
      after: [board(B, A)],
    }
    const MOVED = ['.entries#0.id', '.entries#0.name', '.entries#1.id', '.entries#1.name']

    test('TP: as the whole object, or as the ids of its entries', () => {
      assert.deepEqual(effectOf(round)?.toSorted(), MOVED)
      const patch = { ...put({ order: [B.id, A.id] }), method: 'PATCH' }
      assert.deepEqual(effectOf({ ...round, probe: patch })?.toSorted(), MOVED)
      const tags = { before: twice({ tags: ['x', 'y'] }), after: [{ tags: ['y', 'x'] }] }
      const retag = put({ tags: ['y', 'x'] })
      assert.equal(effectOf({ ...round, ...tags, probe: retag })?.length, 2)
    })

    test('CLEAN: an order the probe did not send, whole or in part', () => {
      for (const body of [board(A, B), { order: [A.id, B.id] }, { order: [B.id] }, { id: B.id }])
        assert.equal(effectOf({ ...round, probe: put(body) }), null, JSON.stringify(body))
      const two = (a: readonly string[], b: readonly string[]) => ({ a, b })
      const both = {
        before: twice(two(['x', 'y'], ['p', 'q'])),
        after: [two(['y', 'x'], ['q', 'p'])],
      }
      assert.equal(effectOf({ ...round, ...both, probe: put({ a: ['y', 'x'] }) }), null)
    })

    test('CLEAN: reads on one side that disagree, one read before it, or another object', () => {
      assert.equal(effectOf({ ...round, before: [board(B, A), board(A, B)] }), null)
      assert.equal(effectOf({ ...round, before: [board(A, B)] }), null)
      assert.equal(effectOf({ ...round, after: [board(B, A), board(A, B)] }), null)
      const [was, now] = [board(A, B, C), board(B, A, C)]
      const drifting = { before: [board(A, C, B), was], after: [now], probe: put(now) }
      assert.equal(effectOf({ ...round, ...drifting }), null, 'only some leaves stood still')
      assert.equal(effectOf({ ...round, read: { path: '/boards/board-8' } }), null)
      assert.equal(effectOf({ ...round, beside: put(board(B, A)) }), null, 'another write')
    })
  })

  test('CLEAN: a count that disagrees, an emptied list, and a read after it that disagrees', () => {
    const before = twice(list(B, A))
    assert.equal(effectOf({ before, after: [{ count: 4, entries: [C, B, A] }] }), null)
    assert.equal(effectOf({ before, after: [list()] }), null)
    assert.equal(effectOf({ before: twice(list(A)), after: [list()] }), null)
    assert.equal(effectOf({ before, after: [list(C, B, A), list(B, A)] }), null)
  })

  test("CLEAN: another write beside the probe, another collection, and the prober's own view", () => {
    const grown = { before: twice(list(B, A)), after: [list(C, B, A)] }
    assert.equal(effectOf({ ...grown, beside: { ...post('/jobs', {}), status: 500 } }), null)
    assert.equal(effectOf({ ...grown, read: { path: '/collections/reviews' } }), null)
    assert.equal(effectOf({ ...grown, reader: 'member' }), null)
  })
})

describe('C. one POST path for every operation', () => {
  const ask = (params: object) => post('/rpc', { op: 'list', ...params })
  const grown = { before: twice(list(B, A)), after: [list(C, B, A)] }

  test('TP: the read passes the collection path in its body', () => {
    const probe = post('/rpc', { op: 'import', into: DRAFTS })
    assert.deepEqual(effectOf({ ...grown, read: ask({ folder: DRAFTS }), probe }), entryLeaves(0))
  })

  test('TP: the same over JSON-RPC', () => {
    const call = (method: string, params: object) =>
      post('/rpc', { jsonrpc: '2.0', id: 1, method, params })
    const round = {
      ...grown,
      read: call('docs/list', { folder: DRAFTS }),
      probe: call('docs/import', { into: DRAFTS }),
    }
    assert.deepEqual(effectOf(round), entryLeaves(0))
  })

  test('TP: an entry removed by its id', () => {
    const probe = post('/rpc', { op: 'remove', id: 'doc-2' })
    const round = { read: ask({}), probe, before: twice(list(A, B)), after: [list(A)] }
    assert.deepEqual(effectOf(round), entryLeaves(1))
  })

  test('CLEAN: another path, two paths, or the address alone', () => {
    const probe = post('/rpc', { op: 'import', into: DRAFTS })
    const reviews = '/collections/reviews'
    assert.equal(effectOf({ ...grown, read: ask({ folder: reviews }), probe }), null)
    assert.equal(effectOf({ ...grown, read: ask({ folder: DRAFTS, at: reviews }), probe }), null)
    const address = post('/rpc', { op: 'import', into: '/rpc' })
    assert.equal(effectOf({ ...grown, read: ask({}), probe: address }), null)
  })

  test("CLEAN: a write of the prober's own profile", () => {
    const shown = (bio: string) => ({ members: [{ name: 'owner' }, { name: 'member', bio }] })
    const probe = post('/rpc', { op: 'saveProfile', bio: 'rewritten' })
    const round = { read: ask({}), probe, before: twice(shown('old')), after: [shown('rewritten')] }
    assert.equal(effectOf({ ...round, reader: 'member' }), null)
  })
})

describe(
  'D. the real prove host attests the POST reads around a write',
  { concurrency: true },
  () => {
    const PERSONAS: readonly LoopbackPersona[] = ['alice', 'bob'].map(handle => ({
      ...{ handle, tenant: `tenant-${handle}`, role: 'member' },
      token: `sess-${handle}-7d10b2c94e`,
    }))
    const dir = mkdtempSync(join(tmpdir(), 'collection-delta-'))
    after(() => rmSync(dir, { recursive: true, force: true }))
    let files = 0

    /** An RPC app on its own database: anyone may rewrite any document, and its reads are `POST`s. */
    async function serve(t: TestContext) {
      const file = join(dir, `app-${++files}.sqlite`)
      const seed = new DatabaseSync(file)
      seed.exec(
        'CREATE TABLE docs (id INTEGER PRIMARY KEY, owner TEXT NOT NULL, title TEXT NOT NULL)',
      )
      seed.close()
      const origin = await startJsonFixture(t, PERSONAS, ({ actor, json }) => {
        if (actor === null) return [401, { error: 'unauthorized' }]
        const db = new DatabaseSync(file)
        try {
          const title = String(json.title)
          if (json.op === 'create') {
            const put = db
              .prepare('INSERT INTO docs (owner, title) VALUES (?, ?)')
              .run(actor, title)
            return [200, { docId: Number(put.lastInsertRowid) }]
          }
          if (json.op === 'save') {
            db.prepare('UPDATE docs SET title = ? WHERE id = ?').run(title, Number(json.docId))
            return [200, { ok: true }]
          }
          return [
            200,
            { docs: db.prepare('SELECT id, title FROM docs WHERE owner = ?').all(actor) },
          ]
        } finally {
          db.close()
        }
      })
      return { origin, file }
    }

    async function adviceOf(t: TestContext, how: 'observed' | 'plain') {
      const live = await serve(t)
      const forkUniverse: ProveForkUniversePort = {
        kind: 'bound',
        port: {
          forkability: forkableAtS0,
          fork: async () => {
            const { origin, file } = await serve(t)
            const dbSnapshots = bindForkDbSnapshotPort({
              exec: {
                run: async argv => runFakeSqlite3Cli(argv, dir, printedRows),
                listSqliteFiles: noSqliteSearch,
                readSession: HERMETIC_READS,
              },
              conns: [{ engine: 'sqlite', container: 'fork-db', file }],
              gaps: [],
            })
            const forkId = `kovo_fork_${String(files).padStart(16, '0')}`
            const pod = { ...FRESH_FORK_POD, ...FORK_IDLE, dbSnapshots }
            const fork = { forkId, origin, fsSentinel: { kind: 'not_armed' }, ...pod } as const
            return { kind: 'forked', fork: { ...fork, dispose: async () => undefined } }
          },
        },
      }
      const kis = loopbackKisCapture(t, live.origin, PERSONAS)
      const { host, counters } = loopbackProveHost(t, live.origin, PERSONAS, {
        ...{ kernelSnapshots: kis.port, forkUniverse },
      })
      const around =
        how === 'observed'
          ? `await kovo.probe(save, { observe: read })`
          : `await read(); await kovo.probe(save); await read()`
      const out = await kis.prove(host, {
        ...{ oracle: 'tenancy_canary', mode: 'write' },
        script: `
        const call = (who, json) => kovo.user(who).fetch('/rpc', { method: 'POST', json });
        const written = kovo.mint('mutationCanary');
        const make = async (who, title) => (await (await call(who, { op: 'create', title })).json()).docId;
        const edit = docId => call('alice', { op: 'save', docId, title: written });
        await edit(await make('alice', 'mine'));
        const docId = await make('bob', String(kovo.mint('victimCanary')));
        const save = () => edit(docId);
        const read = () => call('bob', { op: 'list' });
        ${around};`,
      })
      const dump = JSON.stringify([out, [...counters]])
      assert.equal(out.confirmed, false, dump)
      const sealed = counters.get('coding_prove.post_read_bracket.sealed') ?? 0
      const advised = (name: string): boolean =>
        (counters.get(`coding_prove.authz.authz_effect.readback.${name}`) ?? 0) > 0
      return { advised, sealed, dump }
    }

    test('TP: the attested read that shows the write is the readback, so none is asked for', async t => {
      const { advised, sealed, dump } = await adviceOf(t, 'observed')
      assert.ok(sealed >= 2, dump)
      assert.ok(advised('none.readback_already_recorded'), dump)
      assert.ok(!advised('recipe'), dump)
    })

    test('CLEAN: the same reads, not attested, are writes and no recorded readback', async t => {
      const plain = await adviceOf(t, 'plain')
      assert.equal(plain.sealed, 0, plain.dump)
      assert.ok(!plain.advised('none.readback_already_recorded'), plain.dump)
      assert.ok(plain.dump.includes('post_probe_mutation_before_settlement'), plain.dump)
    })
  },
)
