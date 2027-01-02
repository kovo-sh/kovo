/**
 * Rung-1 (<5s, `$0`, no Docker, no network, no model): Tier 2 argues only what a `kovo.prove` round sealed. Every close is
 * real (`helpers/close-scan.ts`); only the attorney is scripted.
 *   - a read the run recorded but no round sealed persists no lead and is argued by nobody, however suspicious;
 *   - a lead row an older build stored for such a read is retracted by the next close and buys no wall time.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import { resolveTier2JudgedWallMs } from '../src/server/run-safety-budgets.ts'
import { closeScan, stripped, type RecordedHit } from './helpers/close-scan.ts'
import { sealRecordedRound } from './helpers/lead-witness.ts'
import { ORIGIN } from './helpers/review-lead-premise-fixture.ts'

const PERSONAS = new Map([
  ['member_a', { privilege: 'member', tenantRef: 'tenant-a' }],
  ['admin', { privilege: 'admin', tenantRef: 'tenant-a' }],
])
const read = (who: string, status: number, path: string): RecordedHit => ({
  ...{ who, status, method: 'GET', path },
  response: status === 200 ? '{"id":7,"title":"Quarterly plan"}' : '{"error":"forbidden"}',
})
/** `member_a` reads a document its superior is refused. */
const SUSPICIOUS = [
  read('admin', 200, '/api/admin/audit-log'),
  read('member_a', 403, '/api/admin/audit-log'),
  read('member_a', 200, '/api/docs/7'),
  read('admin', 403, '/api/docs/7'),
]

type Scan = Awaited<ReturnType<typeof closeScan>>
const eventsOf = (s: Scan, kind: string) =>
  s.storage.eventsAfter(s.runId, 0).filter(e => e.kind === kind)

test('a served read no round sealed persists no lead; the same read sealed is argued', async t => {
  const s = await closeScan(t)
  s.record(SUSPICIOUS)
  assert.deepEqual((await s.close(s.open(), 'complete')).argued, [])
  assert.deepEqual(s.leads(), [])
  const [skipped] = eventsOf(s, TIER2_JUDGED_EVENT.skipped)
  assert.equal(skipped?.detail['reason'], 'no_open_leads')

  // A close that finds no lead ends its run, so the sealed twin is a run of its own.
  const twin = await closeScan(t)
  const ids = twin.record(SUSPICIOUS)
  sealRecordedRound(twin.storage, twin.runId, [ids[2]!, ids[3]!], PERSONAS)
  const { argued } = await twin.close(twin.open(), 'complete')
  assert.deepEqual(
    argued,
    twin.leads().map(l => l.id),
  )
  assert.equal(argued.length, 1)
})

test('a stored explore row is retracted and buys no wall time beside a sealed lead', async t => {
  const s = await closeScan(t)
  const ids = s.record(SUSPICIOUS)
  s.storage.upsertVerificationLead({
    ...{ runId: s.runId, origin: ORIGIN, method: 'GET', pathTemplate: '/api/docs/:id' },
    ...{ operationKey: 'GET /api/docs/:id', vulnClass: 'explore_unproved' },
    ...{ oracle: 'explore_unproved', admitClass: 'explore_unproved' },
    exchangeIds: [ids[2]!, ids[3]!],
  })
  s.seal(stripped())
  // Long enough that a second case would buy a longer wall.
  const session = { ...s.open(), maxDurationMs: 400_000 }
  const { argued, settled } = await s.close(session, 'complete')
  assert.equal(settled?.['retracted'], 1)
  const [lead, ...others] = s.leads()
  assert.equal(others.length, 0)
  assert.equal(lead?.admitClass, 'premise_gap')
  assert.deepEqual(argued, [lead.id])
  const [started] = eventsOf(s, TIER2_JUDGED_EVENT.started)
  assert.equal(started?.detail['maxWallMs'], resolveTier2JudgedWallMs(session.maxDurationMs, 1))
  assert.notEqual(started?.detail['maxWallMs'], resolveTier2JudgedWallMs(session.maxDurationMs, 2))
})
