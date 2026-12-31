/**
 * An owner readback sent as `POST` is a read when the databases of its fork show it changed nothing (rung 1, `<5s`, `$0`,
 * 127.0.0.1 only).
 *   A. the production round: the real prove host, broker fork dial, snapshot port and kernel over one RPC app per
 *      universe, each on its own SQLite file (the lab's checkout and its in-container `sqlite3` are the faked edges);
 *   B. the readback over sealed facts: what makes two `POST` reads one target, and what refuses them;
 *   C. the persisted plane: lossless through the production store codec, refused whole when it attests no read.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, test, type TestContext } from 'node:test'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import { bindForkDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import type {
  ProveDbSnapshotPort,
  ProveForkUniversePort,
} from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { newRoundOrderClock } from '../src/server/verify/coding-prove/prove-host-order.ts'
import { zeroMutationPostPlaneOf } from '../src/server/verify/coding-prove/prove-post-read-bracket.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import {
  isZeroMutationPostRead,
  readbackDeltaOf,
} from '../src/server/verify/policy-corroboration/readback-delta.ts'
import { wireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import {
  prepareKernelInputSnapshot,
  readKernelInputSnapshot,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { captureHostGapSnapshot } from '../src/server/verify/replay/kis-host-gap-capsule.ts'
import { DIRECT_TEXT_WORK } from '../src/server/verify/replay/kis-text-work.ts'
import { kisInsertExchangeResolver } from '../src/server/verify/replay/kis-v3-store-codec.ts'
import {
  decodeKisZeroMutationPostReads,
  type SealedZeroMutationPostRead,
} from '../src/server/verify/replay/kis-zero-mutation-post-codec.ts'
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

const PERSONAS: readonly LoopbackPersona[] = ['alice', 'bob'].map(handle => ({
  handle,
  tenant: `tenant-${handle}`,
  role: 'member',
  token: `sess-${handle}-2f8c61d0a7`,
}))
const dir = mkdtempSync(join(tmpdir(), 'post-read-bracket-'))
after(() => rmSync(dir, { recursive: true, force: true }))
let files = 0

/** `pure`: `getDoc` only reads. `counting`: it also counts the view, so it is a write. */
type GetDoc = 'pure' | 'counting'

/** One universe: an RPC app that lets any signed-in user save any document, and its own database port. */
async function serveUniverse(t: TestContext, getDoc: GetDoc) {
  const file = join(dir, `universe-${++files}.sqlite`)
  const seed = new DatabaseSync(file)
  seed.exec(
    'CREATE TABLE docs (id INTEGER PRIMARY KEY, owner TEXT NOT NULL, title TEXT NOT NULL, views INTEGER NOT NULL)',
  )
  seed.close()
  const origin = await startJsonFixture(t, PERSONAS, ({ actor, url, json }) => {
    if (actor === null) return [401, { error: 'unauthorized' }]
    const db = new DatabaseSync(file)
    try {
      if (url.pathname === '/rpc/createDoc') {
        const put = db.prepare('INSERT INTO docs (owner, title, views) VALUES (?, ?, 0)')
        return [200, { docId: Number(put.run(actor, String(json.title)).lastInsertRowid) }]
      }
      const docId = Number(json.docId)
      if (url.pathname === '/rpc/saveDoc') {
        db.prepare('UPDATE docs SET title = ? WHERE id = ?').run(String(json.title), docId)
        return [200, { ok: true }]
      }
      if (getDoc === 'counting')
        db.prepare('UPDATE docs SET views = views + 1 WHERE id = ?').run(docId)
      const row = db.prepare('SELECT title FROM docs WHERE id = ? AND owner = ?').get(docId, actor)
      return row === undefined ? [404, { error: 'not_found' }] : [200, { docId, ...row }]
    } finally {
      db.close()
    }
  })
  return { origin, file }
}

/** One proof of a round that runs on a fork (`live`: on the target itself), and what its capsules hold. */
async function prove(
  t: TestContext,
  script: string,
  { getDoc = 'pure', on = 'fork' }: { getDoc?: GetDoc; on?: 'fork' | 'live' } = {},
) {
  let digests = 0
  const countedPort = (file: string): ProveDbSnapshotPort => {
    const port = bindForkDbSnapshotPort({
      exec: {
        run: async argv => runFakeSqlite3Cli(argv, dir, printedRows),
        listSqliteFiles: noSqliteSearch,
        readSession: HERMETIC_READS,
      },
      conns: [{ engine: 'sqlite', container: 'fork-db', file }],
      gaps: [],
    })
    if (port.kind !== 'bound') return port
    const digestScope: typeof port.digestScope = signal => {
      digests += 1
      return port.digestScope(signal)
    }
    return { ...port, digestScope }
  }
  const live = await serveUniverse(t, getDoc)
  let forks = 0
  const forkUniverse: ProveForkUniversePort = {
    kind: 'bound',
    port: {
      forkability: forkableAtS0,
      fork: async () => {
        const { origin, file } = await serveUniverse(t, getDoc)
        const forkId = `kovo_fork_${String(++forks).padStart(16, '0')}`
        const pod = { ...FRESH_FORK_POD, ...FORK_IDLE, dbSnapshots: countedPort(file) }
        const fork = { forkId, origin, fsSentinel: { kind: 'not_armed' }, ...pod } as const
        return { kind: 'forked', fork: { ...fork, dispose: async () => undefined } }
      },
    },
  }
  const kis = loopbackKisCapture(t, live.origin, PERSONAS)
  const { host, counters } = loopbackProveHost(t, live.origin, PERSONAS, {
    kernelSnapshots: kis.port,
    ...(on === 'fork' ? { forkUniverse } : { dbSnapshots: countedPort(live.file) }),
  })
  const out = await kis.prove(host, { oracle: 'tenancy_canary', mode: 'write', script })
  const snapshots = kis.rows.map(row => kis.read(row) ?? assert.fail('an unreadable capsule'))
  const dump = JSON.stringify([out, [...counters], kis.failures])
  assert.deepEqual(kis.failures, [], dump)
  assert.ok(snapshots.length > 0, dump)
  return { out, digests, snapshots, dump, sealed: counters.get(SEALED) ?? 0 }
}
const SEALED = 'coding_prove.post_read_bracket.sealed'

const CREATE = `
  const post = (who, op, json) => kovo.user(who).fetch('/rpc/' + op, { method: 'POST', json });
  const { docId } = await kovo.setup(async () => (await post('bob', 'createDoc', { title: 'plan' })).json());`
const SAVE = "() => post('alice', 'saveDoc', { docId, title: 'rewritten by alice' })"
const READ = "() => post('bob', 'getDoc', { docId })"
const OBSERVED = `${CREATE}
  await kovo.probe(${SAVE}, { observe: ${READ} });`

const probeOf = (s: KernelInputSnapshotV1): KisFact =>
  s.facts.find(f => f.exchangeId === s.claims.probe) ?? assert.fail('no probe')
const withoutPlane = (s: KernelInputSnapshotV1): KernelInputSnapshotV1 => {
  const { zeroMutationPostReads: _, ...rest } = s
  return rest as KernelInputSnapshotV1
}

describe('A. the round on its fork', { concurrency: true }, () => {
  test('TP: a POST readback that changed nothing witnesses the write', async t => {
    const r = await prove(t, OBSERVED)
    assert.ok(r.sealed >= 2, r.dump)
    assert.equal(r.digests, r.sealed * 2, 'only the observations are digested')
    const attested = r.snapshots.filter(s => s.zeroMutationPostReads !== undefined)
    assert.ok(attested.length > 0, r.dump)
    for (const s of attested) {
      const probe = probeOf(s)
      assert.equal(probe.path, '/rpc/saveDoc')
      const cited = new Set(s.zeroMutationPostReads?.map(z => z.exchangeId))
      const paths = s.facts.filter(f => cited.has(f.exchangeId)).map(f => f.path)
      assert.deepEqual(paths, ['/rpc/getDoc', '/rpc/getDoc'])
      const effect = wireEffectOf(s, probe)
      assert.equal(effect?.kind, 'state_delta', r.dump)
      assert.equal(readbackDeltaOf(withoutPlane(s), probe), null, 'the seal alone credits it')
    }
  })

  test('TP: named readback controls are observations too', async t => {
    const r = await prove(
      t,
      `${CREATE}
      await kovo.control('beforeRead', ${READ});
      await kovo.probe(${SAVE});
      await kovo.control('afterRead', ${READ});`,
    )
    assert.ok(r.sealed >= 2, r.dump)
    assert.equal(r.digests, r.sealed * 2, r.dump)
  })

  test('CLEAN: a readback that writes is no read', async t => {
    const r = await prove(t, OBSERVED, { getDoc: 'counting' })
    assert.ok(r.digests >= 4, r.dump)
    assert.equal(r.sealed, 0, r.dump)
    for (const s of r.snapshots) {
      assert.equal(s.zeroMutationPostReads, undefined)
      assert.equal(readbackDeltaOf(s, probeOf(s)), null)
    }
  })

  test('CLEAN: setup, probe and plain POSTs digest nothing, and neither does the live target', async t => {
    const plain = await prove(
      t,
      `${CREATE}
      await post('bob', 'getDoc', { docId });
      await kovo.control(() => post('bob', 'saveDoc', { docId, title: 'by bob' }));
      await kovo.probe(${SAVE});
      await post('bob', 'getDoc', { docId });`,
    )
    assert.deepEqual([plain.digests, plain.sealed], [0, 0], plain.dump)
    const live = await prove(t, OBSERVED, { on: 'live' })
    assert.deepEqual([live.digests, live.sealed], [0, 0], live.dump)
  })
})

const FORK = 'kovo_fork_0000000000000001'
const [S1, S2] = ['a'.repeat(64), 'b'.repeat(64)] as const
const seal = (
  exchangeId: string,
  over: Partial<SealedZeroMutationPostRead['custody']> = {},
): SealedZeroMutationPostRead => ({
  exchangeId,
  custody: { kind: 'fork_db_digest', forkId: FORK, preDigest: S1, postDigest: S1, ...over },
})
const fact = (seq: number, who: string, path: string, body: unknown, answer: unknown): KisFact => ({
  ...{ exchangeId: `x${seq}`, seq, origin: 'http://app-a.test', method: 'POST', path, status: 200 },
  ...{ sentOrder: seq * 2, doneOrder: seq * 2 + 1 },
  requestHeaders: { 'content-type': 'application/json' },
  ...(body === undefined ? {} : { requestBody: JSON.stringify(body) }),
  ...{ responseHeaders: {}, responseBody: JSON.stringify(answer), responseJson: answer },
  ...{ actorPersona: who, actorTenant: `tenant-${who}`, isAnonymous: false },
  stateUniverse: { kind: 'fork', forkId: FORK },
})
/** bob's two reads around alice's write, each asking `asked`. */
function roundOf(
  asked: readonly [unknown, unknown],
  zeroMutationPostReads: readonly SealedZeroMutationPostRead[] = [seal('x1'), seal('x3')],
) {
  const facts = [
    fact(1, 'bob', '/rpc/getDoc', asked[0], { docId: 41, title: 'plan' }),
    fact(2, 'alice', '/rpc/saveDoc', { docId: 41, title: 'rewritten' }, { ok: true }),
    fact(3, 'bob', '/rpc/getDoc', asked[1], { docId: 41, title: 'rewritten' }),
  ]
  const claims = { probe: 'x2', before: 'x1', after: 'x3', anonControls: [], controls: [] }
  return captureHostGapSnapshot(
    {
      ...{ oracle: 'tenancy_canary', reasonCode: 'effect_policy_open', reason: 'open' },
      ...{ missingFact: null, facts, canaries: [] },
      claims: { ...claims, transcript: facts.map(f => f.exchangeId) },
    },
    { zeroMutationPostReads },
  )
}
const deltaOf = (s: KernelInputSnapshotV1) => readbackDeltaOf(s, probeOf(s))

describe('B. two POST reads of one target', () => {
  const asks = { docId: 41, view: { lang: 'en', full: true } }

  test('TP: one canonical body, whatever its key order; a document root; no body', () => {
    const reordered = { view: { full: true, lang: 'en' }, docId: 41 }
    assert.deepEqual(deltaOf(roundOf([asks, reordered])), ['title'])
    assert.deepEqual(deltaOf(roundOf([[41], [41]])), ['title'])
    assert.deepEqual(deltaOf(roundOf([undefined, undefined])), ['title'])
  })

  test('CLEAN: bodies that differ, or that no key can hold whole', () => {
    assert.equal(deltaOf(roundOf([asks, { ...asks, docId: 42 }])), null)
    assert.equal(deltaOf(roundOf([undefined, {}])), null, 'no body is not an empty one')
    const deep = (n: number): unknown => (n === 0 ? 41 : { next: deep(n - 1) })
    assert.equal(
      deltaOf(
        roundOf([
          { docId: 41, at: deep(12) },
          { docId: 41, at: deep(12) },
        ]),
      ),
      null,
    )
    const unread = roundOf([asks, asks])
    const facts = unread.facts.map(f =>
      f.path === '/rpc/getDoc' ? { ...f, requestBody: '{"docId":41,"docId":42}' } : f,
    )
    assert.equal(deltaOf({ ...unread, facts }), null, 'a repeated key')
    const parsed = unread.facts.map(f =>
      f.path === '/rpc/getDoc' ? { ...f, requestBody: { docId: 41 } } : f,
    )
    assert.equal(deltaOf({ ...unread, facts: parsed }), null, 'parsed before it was recorded')
  })

  test('CLEAN: a POST the host did not attest, or one attested on another fork', () => {
    assert.equal(deltaOf(roundOf([asks, asks], [])), null)
    assert.equal(deltaOf(roundOf([asks, asks], [seal('x1')])), null, 'the read after it only')
    const s = roundOf([asks, asks])
    const [first] = s.facts
    assert.ok(first !== undefined && isZeroMutationPostRead(s, first))
    assert.ok(!isZeroMutationPostRead(s, probeOf(s)))
    for (const over of [{ forkId: 'kovo_fork_0000000000000002' }, { postDigest: S2 }])
      assert.ok(!isZeroMutationPostRead({ zeroMutationPostReads: [seal('x1', over)] }, first))
  })

  test('the wire codec still reads every REST POST as a write', () => {
    const [read] = roundOf([asks, asks]).facts
    assert.ok(read !== undefined)
    const { origin, method, path, requestHeaders, requestBody } = read
    const decoded = decodeProtocolRequest({
      ...{ origin, method, path },
      ...{ headers: requestHeaders, body: requestBody },
    })
    assert.equal(decoded.transport, 'rest')
    assert.equal(decoded.isReadOperation, false)
  })
})

describe('B2. one POST path for every operation', () => {
  const MINT = 'cnry-bob-71f0c2'
  /** alice lists the members, bob's host mint among them, around her write of her own profile. */
  function ownWrite(readPath: string, writePath: string) {
    const list = { op: 'listMembers' }
    const shown = (bio: string) => ({ members: [{ name: MINT }, { name: 'alice', bio }] })
    const facts = [
      fact(0, 'bob', '/api/me', {}, { name: 'bob' }),
      fact(1, 'alice', readPath, list, shown('old')),
      fact(2, 'alice', writePath, { op: 'saveProfile', bio: 'rewritten' }, { ok: true }),
      fact(3, 'alice', readPath, list, shown('rewritten')),
    ]
    const canary = {
      ...{ value: MINT, purpose: 'victim_seed' as const, ownerPersona: 'bob' },
      ...{ ownerTenant: 'tenant-bob', mintedInExchangeId: null, mintedSeq: null },
    }
    const claims = { probe: 'x2', before: 'x1', after: 'x3', anonControls: [], controls: [] }
    return captureHostGapSnapshot(
      {
        ...{ oracle: 'tenancy_canary', reasonCode: 'effect_policy_open', reason: 'open' },
        ...{ missingFact: null, facts, canaries: [canary] },
        claims: { ...claims, transcript: facts.map(f => f.exchangeId) },
      },
      { zeroMutationPostReads: [seal('x1'), seal('x3')] },
    )
  }

  for (const [paths, readPath, writePath] of [
    ['a path per operation', '/rpc/listMembers', '/rpc/saveProfile'],
    ['one path for all', '/rpc', '/rpc'],
  ] as const)
    test(`CLEAN: a write of the own profile, ${paths}`, () => {
      const s = ownWrite(readPath, writePath)
      assert.equal(deltaOf(s), null)
      assert.equal(wireEffectOf(s, probeOf(s))?.kind, 'served_only')
    })

  test('TP: the owner reads the change of the named object back over that one path', () => {
    const s = roundOf([{ docId: 41 }, { docId: 41 }])
    const facts = s.facts.map(f => ({ ...f, path: '/rpc' }))
    assert.deepEqual(deltaOf({ ...s, facts }), ['title'])
  })
})

describe('the round state behind the plane', () => {
  /** A bracket over ticks 10-13 around `read` (11-12), and one other exchange of the round (`null`: no longer shown). */
  function planeOf(other: { method: string; span: readonly [number, number] } | null, probe = 'p') {
    const hop = (exchangeId: string, method: string) => ({
      ...{ exchangeId, method, origin: 'http://app-a.test', path: '/rpc/op', query: {} },
      ...{ requestHeaders: {}, requestBody: '', requestJson: undefined },
    })
    const hostClock = newRoundOrderClock()
    hostClock.byId.set('read', { sentOrder: 11, doneOrder: 12 })
    const [sentOrder, doneOrder] = other?.span ?? [9, 14]
    hostClock.byId.set('other', { sentOrder, doneOrder })
    const exchanges = [hop('read', 'POST'), ...(other ? [hop('other', other.method)] : [])]
    const state = {
      ...{ hostClock, postReads: [{ read: seal('read'), openedAt: 10, closedAt: 13 }] },
      exchanges: exchanges as unknown as RoundState['exchanges'],
    }
    return zeroMutationPostPlaneOf(state, probe)
  }
  const SEALED_READ = { zeroMutationPostReads: [seal('read')] }

  test('TP: writes on either side of the bracket, and a read inside it', () => {
    assert.deepEqual(planeOf({ method: 'POST', span: [7, 9] }), SEALED_READ)
    assert.deepEqual(planeOf({ method: 'POST', span: [14, 15] }), SEALED_READ)
    assert.deepEqual(planeOf({ method: 'GET', span: [9, 14] }), SEALED_READ)
  })

  test('CLEAN: a write that overlaps the bracket, a hidden exchange, and the probe itself', () => {
    for (const span of [
      [9, 11],
      [11, 14],
      [9, 14],
    ] as const)
      assert.deepEqual(planeOf({ method: 'POST', span }), {})
    assert.deepEqual(planeOf(null), {})
    assert.deepEqual(planeOf({ method: 'POST', span: [7, 9] }, 'read'), {})
  })
})

describe('C. the persisted plane', () => {
  const asks = { docId: 41 }
  const persisted = (s: KernelInputSnapshotV1) => {
    const prepared = prepareKernelInputSnapshot(s, { runId: 'run-1' }, DIRECT_TEXT_WORK)
    if (prepared.kind !== 'prepared') return assert.fail(prepared.kind)
    const { snapshotJson, exchanges } = prepared.insert
    return readKernelInputSnapshot(snapshotJson, kisInsertExchangeResolver(exchanges))
  }

  test('a sealed plane reads back exactly; an older capsule has none', () => {
    const s = roundOf([asks, asks])
    const read = persisted(s)
    assert.ok(read.ok)
    assert.deepEqual(read.snapshot.zeroMutationPostReads, [seal('x1'), seal('x3')])
    assert.deepEqual(deltaOf(read.snapshot), ['title'])
    assert.ok(!Object.hasOwn(roundOf([asks, asks], []), 'zeroMutationPostReads'))
  })

  const REFUSED: readonly (readonly [string, readonly unknown[]])[] = [
    ['zero_mutation_posts_not_a_filled_list', []],
    ['zero_mutation_post_state_changed', [seal('x1', { postDigest: S2 })]],
    ['zero_mutation_post_digest_invalid', [seal('x1', { preDigest: 'x', postDigest: 'x' })]],
    ['zero_mutation_post_member_unknown', [{ ...seal('x1'), note: 'raw' }]],
    ['zero_mutation_post_repeated', [seal('x1'), seal('x1')]],
    ['zero_mutation_post_is_probe', [seal('x2')]],
    ['zero_mutation_post_exchange_unrecorded', [seal('x9')]],
    ['zero_mutation_post_exchange_unrecorded', [seal('x1', { forkId: 'kovo_fork_2' })]],
  ]
  for (const [i, [reason, zeroMutationPostReads]] of REFUSED.entries())
    test(`refused whole: ${reason} (${i})`, () => {
      const forged = { ...roundOf([asks, asks]), zeroMutationPostReads }
      assert.deepEqual(decodeKisZeroMutationPostReads(forged), { kind: 'malformed', reason })
      const read = persisted(forged as KernelInputSnapshotV1)
      assert.deepEqual(read, { ok: false, reason: 'invalid_capsule' })
    })
})
