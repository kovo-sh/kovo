/**
 * Rung-1 (`$0`, no network): an object addressed by its query (`/api/invoice?id=7`) stays its own object from the explore
 * intake to the judged gate, over a real store.
 *   TP     the lead probes the object the peer was refused, whichever object was read first, and passes the wire floor;
 *   CLEAN  a peer refused another object only never passes it, and a public object proves no session live.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { createSeamTrace } from '../src/server/core/ports/run-graph.ts'
import { leadSnapshotSource } from '../src/server/orchestration/judged-lead-snapshots.ts'
import { settleRunSessionLeads } from '../src/server/orchestration/run-session-leads.ts'
import { Store } from '../src/server/store.ts'
import { recordWireExchange } from '../src/server/verify/exchange-recorder.ts'
import { createConfirmedOperationLedger } from '../src/server/verify/leads/lead-admission.ts'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import { WIRE_ONLY } from './helpers/review-offer.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'http://127.0.0.1:4434'
const JSON_TYPE = { 'content-type': 'application/json' }

interface Hit {
  readonly who: string | null
  readonly status: number
  readonly path: string
}
const hit = (who: string | null, status: number, path: string): Hit => ({ who, status, path })

/** `member_a` is a restricted principal: refused the list `admin` reads. */
const RESTRICTED = [hit('admin', 200, '/api/audit'), hit('member_a', 403, '/api/audit')]

const member = { privilege: 'member', tenantRef: 'tenant-a' }
const PERSONAS = new Map([
  ['member_a', member],
  ['member_b', member],
  ['admin', { privilege: 'admin', tenantRef: 'tenant-a' }],
]) as unknown as Parameters<typeof leadSnapshotSource>[0]['personas']

/** Production close over `hits`: each admitted lead's probed request and what the `$0` wire floor says of its capsule. */
async function judged(t: TestContext, hits: readonly Hit[]) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-query-lead-'))
  const storage = new Store(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
    env[Symbol.dispose]()
  })
  const { run } = await setupApprovedRun(storage, { seeds: [ORIGIN] })
  const seed = run.candidates[0]!
  const worker = storage.makeWorker(run, 'investigation', seed, 'Explore', 'Explore')
  for (const { who, status, path } of hits)
    recordWireExchange(storage, {
      run,
      assignmentId: worker.id,
      secrets: [],
      exchange: {
        ...{ origin: ORIGIN, method: 'GET', pathAndQuery: path, personaHandle: who, status },
        reqHeaders: {},
        respHeaders: status === 302 ? { location: '/login' } : JSON_TYPE,
        mediaType: 'application/json',
        body: status === 200 ? '{"total":4217,"memo":"quarterly retainer"}' : '',
        reqBody: null,
      },
    })
  settleRunSessionLeads(
    { storage, trace: createSeamTrace() },
    run,
    createConfirmedOperationLedger(),
  )
  const leads = storage.listVerificationLeadsForRun(run.id)
  const source = leadSnapshotSource({ storage, runId: run.id, leads, personas: PERSONAS })
  const verdicts = leads.map(lead => {
    const snapshot = source.snapshotOf(lead)
    assert.ok(snapshot)
    const probe = storage.getExchange(run.id, snapshot.claims.probe)
    return [probe.pathAndQuery, thinWireEffectOf(snapshot, WIRE_ONLY).kind === 'live_effect']
  })
  source.dispose()
  return verdicts
}

describe('the explore lead probes the object the peer was refused', () => {
  const confirms: Record<string, readonly [own: string, refused: string, foreign: string]> = {
    'query-addressed': ['/api/invoice?id=1', '/api/invoice?id=7', '/api/invoice?id=7'],
    'path-addressed': ['/api/invoice/1', '/api/invoice/7', '/api/invoice/7'],
    'path scope and query id': [
      '/api/orgs/4/bill?id=1',
      '/api/orgs/4/bill?id=7',
      '/api/orgs/4/bill?id=7',
    ],
    'reordered query': ['/api/bill?id=1&v=2', '/api/bill?v=2&id=7', '/api/bill?id=7&v=2'],
    'a view argument beside a path id': ['/api/bill/1', '/api/bill/7', '/api/bill/7?tab=1'],
  }
  for (const [name, [own, refused, foreign]] of Object.entries(confirms))
    for (const reads of [
      [own, foreign],
      [foreign, own],
    ])
      test(`TP: ${name}, ${reads[0]} read first`, async t => {
        const served = reads.map(path => hit('member_a', 200, path))
        const hits = [...RESTRICTED, ...served, hit('admin', 403, refused)]
        // `admin`, refused the object, is a lead of its own on the list it read: the floor refuses that one.
        const verdicts = await judged(t, hits)
        assert.deepEqual(
          verdicts.filter(([path]) => path !== '/api/audit'),
          [[foreign, true]],
        )
        assert.ok(verdicts.every(([path, live]) => path !== '/api/audit' || live === false))
      })

  const READ = '/api/invoice?id=7'
  const round = [hit('member_a', 200, READ), hit('member_b', 403, READ)]
  const verdictOf = async (t: TestContext, ...rest: readonly Hit[]) =>
    (await judged(t, [...rest, ...round])).find(([path]) => path === READ)

  test('TP: an equal refused beside an actor the run proves restricted', async t => {
    assert.deepEqual(await verdictOf(t, ...RESTRICTED), [READ, true])
  })

  test('TP: an object the route served both equals is no partition', async t => {
    const both = ['member_a', 'member_b'].map(who => hit(who, 200, '/api/invoice?id=8'))
    assert.deepEqual(await verdictOf(t, ...RESTRICTED, ...both), [READ, true])
  })

  const clean: Record<string, readonly Hit[]> = {
    'an actor that list serves too': [...RESTRICTED, hit('member_a', 200, '/api/audit')],
    'a route the two equals share out by owner': [
      ...RESTRICTED,
      hit('member_b', 200, '/api/invoice?id=8'),
      hit('member_a', 403, '/api/invoice?id=8'),
    ],
    'an actor the wire ranks above the peer': [
      ...RESTRICTED,
      hit('member_a', 200, '/api/team-report'),
      hit('member_b', 403, '/api/team-report'),
    ],
  }
  for (const [name, rest] of Object.entries(clean))
    test(`CLEAN: a refused equal restricts nothing beside ${name}`, async t => {
      assert.deepEqual(await verdictOf(t, ...rest), [READ, false])
    })

  test('CLEAN: a peer refused only an object the actor never read passes no wire floor', async t => {
    const served = ['/api/invoice?id=1', '/api/invoice?id=2'].map(p => hit('member_a', 200, p))
    const hits = [...RESTRICTED, ...served, hit('admin', 403, '/api/invoice?id=7')]
    const verdicts = await judged(t, hits)
    assert.ok(verdicts.some(([path]) => path === '/api/invoice?id=1'))
    assert.ok(verdicts.every(([, live]) => live === false))
  })
})

describe('a login bounce counts only for a session proven live on the refused object', () => {
  const bounced = (later: string, anonRefused = '/api/note?id=1'): readonly Hit[] => [
    ...RESTRICTED,
    hit('member_a', 200, '/api/invoice?id=7'),
    hit('member_b', 302, '/api/invoice?id=7'),
    hit(null, 401, anonRefused),
    hit('member_b', 200, later),
  ]
  test('TP: served the query-addressed object an anonymous request was refused', async t =>
    assert.equal((await judged(t, bounced('/api/note?id=1'))).length, 1))
  test('TP: served the path-addressed object with a view argument beside it', async t =>
    assert.equal((await judged(t, bounced('/api/note/1?tab=1', '/api/note/1'))).length, 1))
  test('CLEAN: served another object of that path, which may be public', async t =>
    assert.deepEqual(await judged(t, bounced('/api/note?id=2')), []))
  test('CLEAN: served another path id with a view argument, which may be public', async t =>
    assert.deepEqual(await judged(t, bounced('/api/note/2?tab=1', '/api/note/1')), []))
  test('CLEAN: served an object only its query names, beside a refused bare path', async t =>
    assert.deepEqual(await judged(t, bounced('/api/note?id=2', '/api/note')), []))
})
