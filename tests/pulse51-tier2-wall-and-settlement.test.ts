/**
 * Rung 1 (<5s, no network, no LLM, no container): what the post-loop review spends its one wall on, and what a wall that
 * ends mid-pass keeps. Every case is a real `closeRunSession` over a real store and git intake; only the review's clock,
 * the target teardown it waits for and the attorney are scripted.
 *   1. a slow target teardown spends none of the review wall;
 *   2. a review aborted during that teardown starts no pass, records the skip and leaves no pinned intake behind;
 *   3. every sealed effect opens first, then independent source-only cases take free lanes beside a slow sealed review;
 *   4. a wall that ends mid-pass, all four reviews open, keeps the settled verdict, in the store and in the end event.
 */
import assert from 'node:assert/strict'
import { existsSync, readdirSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import {
  closeRunSession,
  startPostLoopReview,
  type PostLoopReviewPass,
} from '../src/server/orchestration/run-session-close.ts'
import {
  startTier2JudgedPass,
  TIER2_JUDGED_EVENT,
} from '../src/server/orchestration/run-session-judged.ts'
import { closeScan, onPath, REVOKE, stripped, type Argue } from './helpers/close-scan.ts'
import { board, CONVICTS, scripted, type Scan, type Session } from './helpers/post-loop-close.ts'
import { virtualHostRuntime } from './helpers/virtual-host-runtime.ts'

const turns = async (n = 20): Promise<void> => {
  for (let i = 0; i < n; i += 1) await new Promise(resolve => setImmediate(resolve))
}

/** Closes the run with `pass` behind its review, on a virtual review clock and a teardown that ends on `release`. */
function closing(s: Scan, session: Session, pass: PostLoopReviewPass) {
  const clock = virtualHostRuntime()
  const teardown = Promise.withResolvers<void>()
  const pinned = Promise.withResolvers<void>()
  const closed = closeRunSession(
    session,
    {
      ...{ workerStatus: 'complete', workerOutcome: 'done', turnsUsed: 1 },
      ...{ partialReport: true, runStatus: 'complete', threatModel: null, sweep: null },
    },
    () => undefined,
    null,
    (own, reviewed, parent, released) => {
      const graph = Object.create(own.graph, { runtime: { value: clock } })
      const timeline = Object.create(reviewed.timeline, {
        pinning: {
          value: async (pin: Parameters<typeof reviewed.timeline.pinning>[0]) => {
            const intake = await reviewed.timeline.pinning(pin)
            assert.equal(intake.kind, 'pinned')
            pinned.resolve()
            return intake
          },
        },
      })
      return startPostLoopReview(
        Object.create(own, { graph: { value: graph } }),
        { ...reviewed, timeline },
        pass,
        parent,
        Promise.all([released, teardown.promise]).then(() => undefined),
      )
    },
  )
  assert.ok(closed !== null)
  const eventsOf = (kind: string) =>
    s.storage.eventsAfter(s.runId, 0).flatMap(e => (e.kind === kind ? [e.detail] : []))
  return { clock, closed, eventsOf, pinned: pinned.promise, release: () => teardown.resolve() }
}

const judging =
  (argue: Argue): PostLoopReviewPass =>
  (own, plan, intake, wall) =>
    startTier2JudgedPass(own, plan, intake, wall, scripted(argue))

/** Four sealed effects and two board posts, each on its own operation; returns the posts' lead ids. */
function sixLeads(s: Scan): readonly string[] {
  s.seal(stripped())
  for (const path of [REVOKE, '/api/orgs/org-a/keys/archive', '/api/orgs/org-a/keys/rename'])
    s.seal(onPath(stripped(), path))
  board(s, 1, '/api/orgs/org-a/members', 'No role check.')
  board(s, 2, '/api/orgs/org-a/invites', 'No role check.')
  assert.ok(s.storage.run(s.runId).workerConcurrency >= 4)
  const posts = s.storage.listBoardLeads(s.runId).map(post => post.id)
  assert.equal(posts.length, 2)
  return posts
}

test('1. the review wall opens only once the targets are released, whole', async t => {
  const s = await closeScan(t)
  s.seal(stripped())
  const windows: { left: number; max: number; aborted: boolean }[] = []
  const run = closing(s, s.open(), async (_own, plan, _intake, wall) => {
    windows.push({
      left: wall.deadlineMs - run.clock.wallNow(),
      max: plan.maxWallMs,
      aborted: wall.signal.aborted,
    })
  })
  await run.pinned
  // Far longer than any registered review wall.
  await run.clock.advance(24 * 60 * 60 * 1_000)
  assert.equal(windows.length, 0, 'nothing starts while the teardown runs')
  assert.equal(run.clock.pendingTimers(), 0, 'no wall is running yet')
  run.release()
  await run.closed
  assert.equal(windows.length, 1)
  assert.ok(windows[0]!.max > 0)
  assert.deepEqual(windows[0], { left: windows[0]!.max, max: windows[0]!.max, aborted: false })
  assert.equal(run.clock.pendingTimers(), 0, 'the wall ended with its pass')
})

test('2. an abort during the teardown starts no pass and releases the pinned intake', async t => {
  const s = await closeScan(t)
  s.seal(stripped())
  const stop = new AbortController()
  const session = s.open('ahead', stop.signal)
  // Without `.git` the pin is a sealed store of its own, which somebody has to delete.
  rmSync(join(session.repoDir!, '.git'), { recursive: true, force: true })
  const run = closing(s, session, async () => assert.fail('an aborted review starts no pass'))
  await run.pinned
  await turns()
  assert.equal(readdirSync(session.intakeSnapshotParent).length, 1, 'pinned through the teardown')
  stop.abort(new Error('the operator stopped the run'))
  await run.closed
  assert.ok(existsSync(session.intakeSnapshotParent))
  assert.deepEqual(readdirSync(session.intakeSnapshotParent), [])
  assert.deepEqual(run.eventsOf(TIER2_JUDGED_EVENT.skipped), [{ reason: 'aborted_before_review' }])
  assert.deepEqual(run.eventsOf(TIER2_JUDGED_EVENT.started), [])
  assert.deepEqual(run.eventsOf('seam.close.step_failed'), [])
  assert.equal(run.eventsOf('seam.session.closed').length, 1)
})

test('3. four sealed effects and two board posts: one lane per effect, open together, and none for a post', async t => {
  const s = await closeScan(t)
  const posts = sixLeads(s)
  const argued: string[] = []
  const slow = Promise.withResolvers<void>()
  const run = closing(
    s,
    s.open(),
    judging(async ({ leadId }) => {
      argued.push(leadId)
      // The second sealed review stays open after the first one settled.
      if (argued.length === 2) await slow.promise
      return { kind: 'no_verdict', detail: 'scripted abstain' }
    }),
  )
  run.release()
  while (run.eventsOf(TIER2_JUDGED_EVENT.leadAbstained).length === 0) await turns(1)
  await turns()
  assert.equal(argued.length, 4, 'every sealed effect opened while the slow review is open')
  assert.ok(!argued.some(id => posts.includes(id)), 'no post is argued')
  const [started] = run.eventsOf(TIER2_JUDGED_EVENT.started)
  assert.deepEqual([started?.['leads'], started?.['boardLeads'], started?.['lanes']], [4, 2, 4])
  assert.deepEqual(run.eventsOf(TIER2_JUDGED_EVENT.settled), [], 'the slow review holds the pass')
  slow.resolve()
  await run.closed
  assert.equal(argued.length, 4, 'no case is argued twice')
  const [settled] = run.eventsOf(TIER2_JUDGED_EVENT.settled)
  assert.equal(settled?.['argued'], 4)
  assert.equal(settled?.['wallExhausted'], 0)
  const outcomes = settled?.['outcomes'] as Record<string, number>
  assert.equal(outcomes['source_excluded.unwitnessed_source_only'], 2)
})

test('4. a wall that ends mid-pass, all four reviews open, keeps the settled verdict and records its end once', async t => {
  const s = await closeScan(t)
  const posts = sixLeads(s)
  const argued: string[] = []
  const run = closing(
    s,
    s.open(),
    judging(({ leadId }) => {
      argued.push(leadId)
      // The first sealed review convicts; the other three never answer, not even its signal.
      return argued.length === 1 ? Promise.resolve(CONVICTS) : new Promise(() => undefined)
    }),
  )
  run.release()
  while (run.eventsOf(TIER2_JUDGED_EVENT.leadJudged).length === 0) await turns(1)
  const [started] = run.eventsOf(TIER2_JUDGED_EVENT.started)
  await run.clock.advance(Number(started?.['maxWallMs']))
  await run.closed
  assert.equal(argued.length, 4)
  assert.ok(!argued.some(id => posts.includes(id)), 'no post is argued')
  assert.equal(s.storage.listPolicyCorroboratedAssessmentsForRun(s.runId).length, 1)
  assert.deepEqual(run.eventsOf(TIER2_JUDGED_EVENT.settled), [])
  const ends = run.eventsOf(TIER2_JUDGED_EVENT.failed)
  assert.equal(ends.length, 1)
  const { errorName, leads, judged, wallExhausted, faulted, outcomes } = ends[0]!
  assert.deepEqual(
    { errorName, leads, judged, wallExhausted, faulted, outcomes },
    {
      errorName: 'Tier2JudgedWallBudgetExhausted',
      ...{ leads: 6, judged: 1, wallExhausted: 3, faulted: 0 },
      outcomes: {
        judged: 1,
        'source_excluded.unwitnessed_source_only': 2,
        'unsettled.wall_exhausted': 3,
      },
    },
  )
  assert.equal(run.eventsOf('seam.session.closed').length, 1)
})
