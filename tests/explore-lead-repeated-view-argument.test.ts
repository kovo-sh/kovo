/**
 * Rung-1 (`$0`, no network): a repeated query name (`?expand=a&expand=b`) only the served read carries is a view of the
 * object its path names, exactly like a single one, from the explore intake to the judged gate, over a real store.
 *   TP     the lead probes the refused object and passes the wire floor, however many copies the view argument has;
 *   CLEAN  another path id, or another id only the query names, is another object and passes no floor.
 */
import { brokerHeaderFields } from '../src/server/boundary/transport/broker-types.ts'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { createSeamTrace } from '../src/server/core/ports/run-graph.ts'
import { settleRunSessionLeads } from '../src/server/orchestration/run-session-leads.ts'
import { Store } from '../src/server/store.ts'
import { recordWireExchange } from '../src/server/verify/exchange-recorder.ts'
import { decodedWireOf, namesObjectOf } from '../src/server/verify/leads/run-wire-rows.ts'
import { evidenceOf, reviewedWitness } from './helpers/lead-witness.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'http://127.0.0.1:4435'
const JSON_TYPE = { 'content-type': 'application/json' }
const OWN = '/api/bill/1'
const REFUSED = '/api/bill/7'
const PERSONAS = new Map([
  ['member_a', { privilege: 'member', tenantRef: 'tenant-a' }],
  ['admin', { privilege: 'admin', tenantRef: 'tenant-a' }],
])

const namesObject = (refused: string, served: string): boolean => {
  const [refusal, probe] = [refused, served].map(pathAndQuery => {
    const wire = decodedWireOf({
      ...{ origin: ORIGIN, method: 'GET', pathAndQuery, personaHandle: 'member_a', status: 200 },
      ...{ responseHeaders: JSON_TYPE, responseBody: '{"total":4217}' },
    })
    assert.ok(wire !== null)
    return wire.target
  })
  return namesObjectOf(refusal!, probe!)
}

/**
 * Production close of a run where the restricted `member_a` is served `reads` and `admin` is refused `refused`: each
 * lead `member_a`'s reads admitted, and whether its capsule passes the `$0` wire floor.
 */
async function judged(t: TestContext, reads: readonly string[], refused: string) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-view-lead-'))
  const storage = new Store(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
    env[Symbol.dispose]()
  })
  const { run } = await setupApprovedRun(storage, { seeds: [ORIGIN] })
  const worker = storage.makeWorker(run, 'investigation', run.candidates[0]!, 'Explore', 'Explore')
  const hits = [
    ['admin', 200, '/api/audit'],
    ['member_a', 403, '/api/audit'],
    ...reads.map(path => ['member_a', 200, path] as const),
    ['admin', 403, refused],
  ] as const
  for (const [personaHandle, status, pathAndQuery] of hits)
    recordWireExchange(storage, {
      run,
      assignmentId: worker.id,
      secrets: [],
      exchange: {
        ...{ origin: ORIGIN, method: 'GET', pathAndQuery, personaHandle, status },
        reqHeaders: brokerHeaderFields({}),
        respHeaders: brokerHeaderFields(JSON_TYPE),
        mediaType: 'application/json',
        body: status === 200 ? '{"total":4217,"memo":"quarterly retainer"}' : '',
        reqBody: null,
      },
    })
  const graph = { storage, trace: createSeamTrace() }
  settleRunSessionLeads(graph, run, evidenceOf(graph, run.id))
  return storage.listVerificationLeadsForRun(run.id).flatMap(lead => {
    const { snapshot, wire } = reviewedWitness(storage, run.id, lead, PERSONAS)
    const { pathAndQuery } = storage.getExchange(run.id, snapshot.claims.probe)
    return pathAndQuery === '/api/audit' ? [] : [[pathAndQuery, wire.kind === 'live_effect']]
  })
}

describe('a view argument beside a path id is no object, however often it repeats', () => {
  for (const view of ['', '?expand=a', '?expand=a&expand=b', '?expand=a&tab=1&expand=b'])
    test(`TP: the read \`${REFUSED}${view}\` is the lead's probe and passes the wire floor`, async t => {
      const served = `${REFUSED}${view}`
      assert.equal(namesObject(REFUSED, served), true)
      assert.deepEqual(await judged(t, [OWN, served], REFUSED), [[served, true]])
    })

  test('TP: a repeated argument both sides carry stays equal beside one only the probe has', () => {
    assert.equal(namesObject(`${REFUSED}?x=1&x=2`, `${REFUSED}?tab=1&x=1&x=2`), true)
    assert.equal(namesObject(`${REFUSED}?tab=1`, `${REFUSED}?expand=a&expand=b&tab=1`), true)
  })
})

describe('CLEAN: another object never matches beside a repeated argument', () => {
  const distinct: Record<string, readonly [refused: string, served: string]> = {
    'another path id': ['/api/bill/7', '/api/bill/8?expand=a&expand=b'],
    'another query id': ['/api/bill?id=7', '/api/bill?id=8&expand=a&expand=b'],
    'a query id beside a refused bare path': ['/api/bill', '/api/bill?id=7&id=8'],
    'a view argument beside a query id': ['/api/bill?id=7', '/api/bill?id=7&expand=a&expand=b'],
    'one more copy of a query id': ['/api/bill?id=7', '/api/bill?id=7&id=8'],
    'another query id under one path scope': [
      '/api/orgs/4/bill?id=7',
      '/api/orgs/4/bill?id=1&id=2',
    ],
    'a copy that differs under one path scope': [
      '/api/orgs/4/bill?id=1&id=7',
      '/api/orgs/4/bill?id=1&id=8',
    ],
    'the copies in another order': ['/api/orgs/4/bill?id=1&id=2', '/api/orgs/4/bill?id=2&id=1'],
    'a repeated argument only the refusal carries': ['/api/bill/7?id=1&id=2', '/api/bill/7'],
  }
  for (const [name, [refused, served]] of Object.entries(distinct))
    test(name, async t => {
      assert.equal(namesObject(refused, served), false)
      const verdicts = await judged(t, [served], refused)
      assert.ok(verdicts.every(([, live]) => live === false))
    })
})
