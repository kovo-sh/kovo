/**
 * Rung-1 (<5s, no Docker, no network, no LLM): a close whose lead settlement failed never reads as a run without leads.
 *
 * Every case drives the real `closeRunSession` -> `startPostLoopReview` over a composed run session, the real `Store`,
 * sealed capsules and a git intake. Faults are injected in the store's own SQLite schema or rows; only the pass behind
 * the plan (the external model edge) is scripted.
 *   - fault arms: an unreadable capsule, a refused write and a settlement throw each skip under their own reason, with
 *     or without a board lead beside them;
 *   - clean twins: a run that admits no lead, or only a dismissed one, still skips as `no_open_leads`; an admitted lead is
 *     reviewed.
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import { bindSwarmLeadPersistence } from '../src/server/engine/live-adapters.ts'
import {
  closeRunSession,
  startPostLoopReview,
} from '../src/server/orchestration/run-session-close.ts'
import type { Tier2JudgedPlan } from '../src/server/orchestration/run-session-judged.ts'
import { closeScan, onPath, provenPublic, REVOKE, stripped } from './helpers/close-scan.ts'

type Scan = Awaited<ReturnType<typeof closeScan>>

/** Closes the run for real; returns its skips, its failed close steps and the plan its review was handed, if any. */
async function closed(s: Scan, asReviewEnds: Scan['pauseAfter'] | null = null) {
  const cursor = s.storage.eventsAfter(s.runId, 0).length
  const plans: Tier2JudgedPlan[] = []
  await closeRunSession(
    s.open(),
    {
      ...{ workerStatus: 'complete', workerOutcome: 'done', turnsUsed: 1 },
      ...{ partialReport: true, runStatus: 'complete', threatModel: null, sweep: null },
    },
    () => undefined,
    null,
    (session, reviewed, parent, released) => {
      const review = startPostLoopReview(
        session,
        reviewed,
        async (_s, plan) => void plans.push(plan),
        parent,
        released,
      )
      return asReviewEnds === null ? review : asReviewEnds(review)
    },
  )
  const detailsOf = (kind: string) =>
    s.storage
      .eventsAfter(s.runId, 0)
      .slice(cursor)
      .flatMap(e => (e.kind === kind ? [e.detail] : []))
  return {
    skipped: detailsOf('policy.tier2_judged.skipped'),
    failedSteps: detailsOf('seam.close.step_failed').map(d => d['step']),
    persistFailed: detailsOf('v9.lead.persist_failed'),
    plans: plans.map(p => ({
      leadSet: p.leadSet.kind,
      leads: p.leads.length,
      boardLeads: p.boardLeads.length,
    })),
  }
}

/** The store refuses `op` on the lead table. */
const refuseLeads = (s: Scan, op: 'INSERT' | 'DELETE'): void =>
  s.storage.client.exec(
    `CREATE TRIGGER refuse_leads BEFORE ${op} ON verification_leads BEGIN SELECT RAISE(ABORT, 'refused'); END`,
  )
const breakCapsule = (s: Scan): void => {
  s.seal(stripped())
  s.storage.client
    .prepare('UPDATE kernel_input_snapshots SET snapshot_json = ? WHERE id = ?')
    .run('{not json', s.seal(onPath(stripped(), REVOKE)))
}
/** The settlement's first read throws. */
const breakSettlement = (t: TestContext, s: Scan): void => {
  s.seal(stripped())
  t.mock.method(s.storage, 'listKernelInputSnapshots', () => {
    throw new TypeError('capsule listing failed')
  })
}
const postBoardLead = (s: Scan): void =>
  bindSwarmLeadPersistence(
    s.storage,
    s.storage.run(s.runId),
    [],
  )({
    ...{ source: 'board_lead', workerId: 'w1', mode: 'root', area: 'src', targetArea: null },
    ...{ boardSeq: 1, attachedFrom: null, oracle: 'intra_tenant_rbac', text: 'No role check.' },
    ...{ route: `POST ${REVOKE}`, origin: null, routePath: REVOKE },
  })

test('an unreadable capsule skips as lead_selection_unreadable', async t => {
  const s = await closeScan(t)
  breakCapsule(s)
  const got = await closed(s)
  assert.deepEqual(got.skipped, [{ reason: 'lead_selection_unreadable', unreadableSnapshots: 1 }])
  assert.deepEqual([got.plans, got.failedSteps], [[], []])
})

test('a refused lead write skips as lead_persist_failed', async t => {
  const s = await closeScan(t)
  s.seal(stripped())
  refuseLeads(s, 'INSERT')
  const got = await closed(s)
  const [event] = got.persistFailed
  const [errorName] = event!['errorNames'] as string[]
  assert.ok(errorName)
  assert.deepEqual(got.skipped, [{ reason: 'lead_persist_failed', admitted: 1, errorName }])
  assert.deepEqual(got.plans, [])
})

test('a refused retraction with zero admitted leads is still lead_persist_failed', async t => {
  const s = await closeScan(t)
  s.seal(stripped())
  await s.close(s.open(), 'budget_paused')
  assert.equal(s.leads().length, 1)
  s.seal(provenPublic(stripped()))
  refuseLeads(s, 'DELETE')
  const [skip, ...rest] = (await closed(s)).skipped
  assert.deepEqual([skip?.['reason'], skip?.['admitted'], rest], ['lead_persist_failed', 0, []])
})

test('a settlement throw skips as lead_settle_faulted', async t => {
  const s = await closeScan(t)
  breakSettlement(t, s)
  const got = await closed(s)
  assert.deepEqual(got.skipped, [{ reason: 'lead_settle_faulted' }])
  assert.deepEqual([got.plans, got.failedSteps], [[], ['settle_review_leads']])
})

test('a board lead beside a fault opens no review: the skip still names the fault', async t => {
  const faults = {
    lead_selection_unreadable: breakCapsule,
    lead_persist_failed: (s: Scan) => {
      s.seal(stripped())
      refuseLeads(s, 'INSERT')
    },
    lead_settle_faulted: (s: Scan) => breakSettlement(t, s),
  }
  for (const [reason, fault] of Object.entries(faults)) {
    const s = await closeScan(t)
    postBoardLead(s)
    fault(s)
    const got = await closed(s)
    assert.deepEqual(got.plans, [])
    assert.deepEqual(
      got.skipped.map(d => d['reason']),
      [reason],
    )
  }
})

test('a board lead alone skips as no_open_leads; beside an admitted lead it rides along on the plan', async t => {
  const alone = await closeScan(t)
  postBoardLead(alone)
  const got = await closed(alone)
  assert.deepEqual([got.skipped, got.plans], [[{ reason: 'no_open_leads' }], []])

  const beside = await closeScan(t)
  postBoardLead(beside)
  beside.seal(stripped())
  assert.deepEqual((await closed(beside)).plans, [
    { leadSet: 'reconciled', leads: 1, boardLeads: 1 },
  ])
})

test('clean twin: a run that admits no lead still skips as no_open_leads', async t => {
  const empty = await closed(await closeScan(t))
  assert.deepEqual(empty.skipped, [{ reason: 'no_open_leads' }])
  assert.deepEqual([empty.plans, empty.failedSteps, empty.persistFailed], [[], [], []])

  const refuted = await closeScan(t)
  refuted.seal(provenPublic(stripped()))
  assert.deepEqual((await closed(refuted)).skipped, [{ reason: 'no_open_leads' }])
})

test('clean twin: a dismissed lead leaves none open; an admitted one is reviewed', async t => {
  const s = await closeScan(t)
  s.seal(stripped())
  const reviewed = await closed(s, s.pauseAfter)
  assert.deepEqual(reviewed.plans, [{ leadSet: 'reconciled', leads: 1, boardLeads: 0 }])
  assert.deepEqual(reviewed.skipped, [])

  s.storage.setVerificationLeadDisposition(s.runId, s.leads()[0]!.id, 'dismissed')
  const dismissed = await closed(s)
  assert.deepEqual([dismissed.skipped, dismissed.plans], [[{ reason: 'no_open_leads' }], []])
})
