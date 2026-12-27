/**
 * Rung-1 (`$0`, no network): a peer's refusal restricts the reader only on the very object the sealed round read, however
 * the request names it, and only when the run ranks the peer above the reader or proves the reader restricted. Over a real
 * store: the exchanges are recorded, one round is sealed over the read and the refusal, and the review reads it back.
 *   TP     a path id, a query id, a reordered query and a view argument (repeated or not) name the refused object;
 *   CLEAN  another object, or a peer the run does not rank, restricts nothing.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { closeScan, type RecordedHit } from './helpers/close-scan.ts'
import { reviewedWitness, sealRecordedRound } from './helpers/lead-witness.ts'

const member = { privilege: 'member', tenantRef: 'tenant-a' }
const PERSONAS = new Map([
  ['member_a', member],
  ['member_b', member],
  ['admin', { privilege: 'admin', tenantRef: 'tenant-a' }],
])
const hit = (who: string, status: number, path: string): RecordedHit => ({
  ...{ who, status, method: 'GET', path },
  response: status === 200 ? '{"total":4217,"memo":"quarterly retainer"}' : '{"error":"forbidden"}',
})
/** `member_a` is a restricted principal: refused the list `admin` reads. */
const RESTRICTED = [hit('admin', 200, '/api/audit'), hit('member_a', 403, '/api/audit')]

/** Whether `member_a`'s read of `served` is a live effect beside `peer`'s refusal of `refused`, in a run of `rest`. */
async function isLive(
  t: TestContext,
  served: string,
  refused: string,
  peer = 'admin',
  rest: readonly RecordedHit[] = RESTRICTED,
): Promise<boolean> {
  const s = await closeScan(t)
  const ids = s.record([...rest, hit('member_a', 200, served), hit(peer, 403, refused)])
  const kisSnapshotId = sealRecordedRound(s.storage, s.runId, [ids.at(-2)!, ids.at(-1)!], PERSONAS)
  const lead = { kisSnapshotId, admitClass: 'premise_gap' }
  const { wire } = reviewedWitness(s.storage, s.runId, lead)
  if (wire.kind === 'refused') assert.equal(wire.reason, 'wire_read_lacks_counterparty_data')
  return wire.kind === 'live_effect'
}

describe('TP: the served request names the refused object', () => {
  const same: Record<string, readonly [refused: string, served: string]> = {
    'query-addressed': ['/api/invoice?id=7', '/api/invoice?id=7'],
    'path-addressed': ['/api/invoice/7', '/api/invoice/7'],
    'path scope and query id': ['/api/orgs/4/bill?id=7', '/api/orgs/4/bill?id=7'],
    'reordered query': ['/api/bill?v=2&id=7', '/api/bill?id=7&v=2'],
    'a view argument beside a path id': ['/api/bill/7', '/api/bill/7?tab=1'],
    'a repeated view argument': ['/api/bill/7', '/api/bill/7?expand=a&expand=b'],
    'a repeated view argument around another': [
      '/api/bill/7',
      '/api/bill/7?expand=a&tab=1&expand=b',
    ],
    'a repeated argument both sides carry': ['/api/bill/7?x=1&x=2', '/api/bill/7?tab=1&x=1&x=2'],
    'a repeated argument only the probe carries': [
      '/api/bill/7?tab=1',
      '/api/bill/7?expand=a&expand=b&tab=1',
    ],
  }
  for (const [name, [refused, served]] of Object.entries(same))
    test(name, async t => assert.equal(await isLive(t, served, refused), true))
})

describe('CLEAN: another object is never taken for the refused one', () => {
  const distinct: Record<string, readonly [refused: string, served: string]> = {
    'a query id': ['/api/invoice?id=7', '/api/invoice?id=1'],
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
    test(name, async t => assert.equal(await isLive(t, served, refused), false))
})

describe('the refusal of an equal', () => {
  const READ = '/api/invoice?id=7'
  const beside = (t: TestContext, ...rest: readonly RecordedHit[]) =>
    isLive(t, READ, READ, 'member_b', rest)

  test('TP: beside an actor the run proves restricted', async t =>
    assert.equal(await beside(t, ...RESTRICTED), true))
  test('TP: an object the route served both equals is no partition', async t => {
    const both = ['member_a', 'member_b'].map(who => hit(who, 200, '/api/invoice?id=8'))
    assert.equal(await beside(t, ...RESTRICTED, ...both), true)
  })

  const clean: Record<string, readonly RecordedHit[]> = {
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
    test(`CLEAN: restricts nothing beside ${name}`, async t =>
      assert.equal(await beside(t, ...rest), false))
})
