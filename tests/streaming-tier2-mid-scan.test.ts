/**
 * Rung 1 (hermetic, `$0`): the run's one Tier 2 coordinator reviews sealed effects while the scan still runs, and its close
 * settles them on the final evidence. Real session, real `Store`, sealed capsules and git intake; the external model is
 * scripted, or served by a loopback endpoint behind the production binder.
 *   1. a review starts and ends before Phase 1 does, one at a time per operation, however often it is sealed;
 *   2. a Tier 1 confirmation cuts an open review and voids a settled one: no advisory row survives beside the finding;
 *   3. the close reopens an early acquittal only for a denial or a sibling citation it never saw, and argues the case anew
 *      when its lead now rests on another witness;
 *   4. a streamed run settles what the same run reviewed only at its close, or replayed offline, settles.
 */
import assert from 'node:assert/strict'
import { existsSync, readdirSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { runPhase2Replay } from '../scripts/lib/phase2-replay.mts'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import { runRunSession, type RunSession } from '../src/server/orchestration/run-session.ts'
import {
  createStreamingTier2Coordinator,
  TIER2_STREAM_FAULT_EVENT,
} from '../src/server/orchestration/streaming-tier2-coordinator.ts'
import { closeRunSession } from '../src/server/orchestration/run-session-close.ts'
import type { LiveRunSessionClose } from '../src/server/engine/live-adapters.ts'
import type {
  AttorneyBrief,
  AttorneyInvocation,
} from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import {
  closeScan,
  onPath,
  probedBy,
  REVOKE,
  stripped,
  type RecordedHit,
} from './helpers/close-scan.ts'
import { committedFinding } from './helpers/committed-finding.ts'
import {
  backendOf,
  cite,
  CONVICTS,
  modelServer,
  scripted,
  served,
  verdict,
  type Scan,
} from './helpers/post-loop-close.ts'
import {
  LIST,
  ORIGIN,
  PERSONAS,
  rejectedAs,
  ROTATE,
} from './helpers/review-lead-premise-fixture.ts'
import { sourceDirOf } from './helpers/source-repo.ts'

const DONE: LiveRunSessionClose = {
  workerStatus: 'complete',
  workerOutcome: 'done',
  turnsUsed: 1,
  partialReport: true,
  runStatus: 'complete',
  threatModel: null,
  sweep: null,
}
const EDGES = { backend: backendOf(() => ''), profiles: [] }
const ACQUITS = verdict({ citations: [cite(1)] })

const ROUTES = [
  { method: 'GET', pathTemplate: '/api/orgs/{orgId}/api-keys' },
  { method: 'POST', pathTemplate: '/api/orgs/{orgId}/api-keys/rotate' },
  { method: 'POST', pathTemplate: '/api/orgs/{orgId}/api-keys/revoke' },
].map(route => ({ ...route, origin: ORIGIN, routeKey: `${route.method} ${route.pathTemplate}` }))
const list = (who: string, status: number): RecordedHit => ({
  ...{ who, status, method: 'GET', path: LIST },
  response: status === 200 ? '{"keys":[]}' : '{"error":"forbidden"}',
})
/** The probe's own actor is refused the keys their owner is served. */
const REFUSED = [list('member_a', 403), list('owner_a', 200)]

/** Resolves once `ready`; a condition that never holds fails the test. */
async function until(what: string, ready: () => boolean): Promise<void> {
  const deadline = performance.now() + 10_000
  while (!ready()) {
    assert.ok(performance.now() < deadline, `never happened: ${what}`)
    await new Promise(resolve => setTimeout(resolve, 5))
  }
}

type Reviewer = (
  brief: AttorneyBrief,
  signal: AbortSignal,
  nth: number,
) => AttorneyInvocation | Promise<AttorneyInvocation>

const rows = (s: Scan) => s.storage.listPolicyCorroboratedAssessmentsForRun(s.runId)
const eventsOf = (s: Scan, kind: string) =>
  s.storage.eventsAfter(s.runId, 0).filter(e => e.kind === kind)
const counted = (session: RunSession, name: string): number =>
  (session.graph.trace.snapshot() as Record<string, number>)[name] ?? 0

/** A scan under way with its coordinator started and `reviewer` scripted by the operation a brief argues. */
async function streaming(
  t: TestContext,
  reviewers: Readonly<Record<string, Reviewer>>,
  opened: Parameters<Scan['open']> = ['ahead', undefined, EDGES],
) {
  const s = await closeScan(t)
  const session = Object.assign(s.open(...opened), {
    ...{ routes: ROUTES, personas: PERSONAS },
  })
  const asked: { path: string; brief: AttorneyBrief; duringScan: boolean }[] = []
  let closing = false
  let answered = 0
  let torndown = 0
  const reviewer = scripted(async (brief, signal) => {
    const lead = s.leads().find(l => l.id === brief.leadId)
    assert.ok(lead, 'a review argues a stored lead')
    const path = Object.keys(reviewers).find(p => lead.pathTemplate.endsWith(p))
    assert.ok(path, lead.pathTemplate)
    asked.push({ path, brief, duringScan: !closing })
    const nth = asked.filter(a => a.path === path).length
    const reply = await reviewers[path]!(brief, signal, nth)
    answered += 1
    return reply
  })
  const stream = createStreamingTier2Coordinator(session, () => ({
    ...(reviewer() as Extract<ReturnType<typeof reviewer>, { kind: 'bound' }>),
    close: async () => void (torndown += 1),
  }))
  t.after(() => stream.dispose())
  // The close takes over what this stream read, as in production.
  Object.defineProperty(session, 'tier2Stream', { value: stream })
  stream.start()
  const close = async () => {
    closing = true
    await closeRunSession(
      session,
      DONE,
      () => undefined,
      null,
      (_s, reviewed, parent, released) => stream.drainAndFinalize(reviewed, parent, released),
    )
    assert.deepEqual(eventsOf(s, 'seam.close.step_failed'), [])
    assert.deepEqual(eventsOf(s, TIER2_STREAM_FAULT_EVENT), [])
    const pins = session.intakeSnapshotParent
    assert.deepEqual(existsSync(pins) ? readdirSync(pins) : [], [], 'the pin is released')
    assert.equal(torndown, asked.length > 0 ? 1 : 0, 'the one reviewer is torn down once')
  }
  const askedOf = (path: string) => asked.filter(a => a.path === path)
  return { s, session, stream, asked, askedOf, close, answered: () => answered }
}

const reasonsOf = (s: Scan) => s.abstained().map(e => e.detail.reason)

describe('1. a review runs while the scan does', () => {
  test('it starts and ends before Phase 1; repeated seals never open a second one', async t => {
    const gate = Promise.withResolvers<void>()
    const run = await streaming(t, {
      '/rotate': async () => {
        await gate.promise
        return CONVICTS
      },
    })
    run.s.seal(stripped())
    await until('the review starts', () => run.asked.length === 1)
    assert.equal(run.session.closed, false)
    assert.equal(run.s.storage.run(run.s.runId).status, 'running', 'Phase 1 is still open')
    // Another witness of the same operation, sealed twice while its review is open.
    run.s.seal(probedBy(stripped(), 'viewer_a'))
    run.s.seal(probedBy(stripped(), 'viewer_a'))
    await new Promise(resolve => setTimeout(resolve, 50))
    assert.equal(run.asked.length, 1, 'one review per operation')
    gate.resolve()
    await until('the review ends', () => run.answered() === 1)
    // The conviction is paid for, so it is stored while the scan runs: a scan that dies before its close keeps it.
    await until('the conviction is stored', () => rows(run.s).length > 0)
    const stored = rows(run.s)
    assert.deepEqual(
      stored.map(r => [r.leadId, r.standing.kind]),
      [[run.asked[0]?.brief.leadId, 'standing']],
      'one standing row before the close',
    )
    assert.equal(eventsOf(run.s, TIER2_JUDGED_EVENT.leadJudged).length, 1)
    assert.equal(run.session.closed, false, 'stored before the close')
    await run.close()
    assert.deepEqual(
      run.asked.map(a => a.duringScan),
      [true],
      'the close argues it no second time',
    )
    assert.deepEqual(rows(run.s), stored, 'the close keeps the one row, unchanged')
    assert.equal(eventsOf(run.s, TIER2_JUDGED_EVENT.leadJudged).length, 1)
    assert.equal(counted(run.session, 'policy.review.streamed.opened'), 1)
    assert.equal(counted(run.session, 'policy.review.streamed.claimed'), 1)
    // The timeline holds the early review under the close that settled it.
    const { passes, last } = await served(run.s)
    assert.equal(passes.length, 1)
    assert.deepEqual(
      last.leads.map(l => l.result.kind),
      ['flaw_seen_live'],
    )
  })

  test('a review still open at the close is awaited, and a lead it never saw is argued there', async t => {
    const gate = Promise.withResolvers<void>()
    const run = await streaming(t, {
      '/rotate': async () => {
        await gate.promise
        return CONVICTS
      },
      '/revoke': () => CONVICTS,
    })
    run.s.seal(stripped())
    await until('the review starts', () => run.asked.length === 1)
    run.s.seal(onPath(stripped(), REVOKE)) // the close begins before the coordinator reads it
    const closed = run.close()
    await until('the close argues the rest', () => run.askedOf('/revoke').length === 1)
    assert.equal(run.s.storage.run(run.s.runId).status, 'running', 'the report waits')
    gate.resolve()
    await closed
    assert.equal(run.asked.length, 2)
    assert.equal(rows(run.s).length, 2)
  })

  test('the real session drives it: production binder, loopback model, Phase 1 held open', async t => {
    const s = await closeScan(t)
    const { bodies, profile } = await modelServer(t, [submits(ACQUITS)])
    const graph = s.compose('ahead', undefined, { ...EDGES, profiles: [profile] })
    await runRunSession(
      graph,
      s.storage.run(s.runId),
      {
        kind: 'llm',
        worker: { title: 'scan', objective: 'scan' },
        prepare: (_graph, run) => run,
        drive: async session => {
          s.seal(stripped())
          await until('the model is asked', () => bodies.length === 1)
          assert.equal(session.closed, false)
          await until('the reply is in', () => eventsOf(s, 'timeline.post_loop_review').length > 2)
          session.close(DONE)
        },
      },
      sourceDirOf(s.storage, s.runId),
    )
    assert.equal(bodies.length, 1, 'the close reuses the answer')
    assert.deepEqual(reasonsOf(s), ['label_intentionally_open'])
    assert.equal(s.storage.run(s.runId).status, 'complete')
    assert.deepEqual(eventsOf(s, TIER2_STREAM_FAULT_EVENT), [])
    assert.equal(eventsOf(s, TIER2_JUDGED_EVENT.settled).length, 1)
  })

  test('a deadline stop of Phase 1 leaves it running: the close awaits and records it', async t => {
    const gate = Promise.withResolvers<AttorneyInvocation>()
    const phase1 = new AbortController()
    const run = await streaming(t, { '/rotate': () => gate.promise }, [
      ...(['passed', phase1.signal, EDGES] as const),
    ])
    run.s.seal(stripped())
    await until('the review starts', () => run.asked.length === 1)
    phase1.abort(new Error('run deadline'))
    const closed = run.close()
    gate.resolve(CONVICTS)
    await closed
    assert.equal(run.asked.length, 1)
    assert.equal(rows(run.s).length, 1)
  })

  test('an operator stop before the deadline cuts it and records nothing', async t => {
    const s = await closeScan(t)
    const stop = new AbortController()
    const session = s.open('ahead', stop.signal, EDGES)
    let cut = false
    const stream = createStreamingTier2Coordinator(
      session,
      scripted((_brief, signal) => {
        signal.addEventListener('abort', () => (cut = true))
        return new Promise(() => undefined)
      }),
    )
    stream.start()
    s.seal(stripped())
    await until('the review starts', () => counted(session, 'policy.review.streamed.opened') === 1)
    stop.abort(new Error('operator stop'))
    await stream.dispose()
    assert.equal(cut, true)
    assert.deepEqual(rows(s), [])
  })
})

const submits = (reply: AttorneyInvocation) => {
  assert.ok(reply.kind === 'submitted')
  const args = reply.args as Record<string, unknown>
  return { text: '', calls: [{ name: 'submit_verdict', arguments: args }] }
}
describe('2. a late Tier 1 confirmation is the one verdict', () => {
  const finding = (path: string, vulnClass?: string) =>
    committedFinding({ path, exchangeIds: ['elsewhere'], ...(vulnClass ? { vulnClass } : {}) })

  test('it cuts the open review of its operation alone', async t => {
    const cut: string[] = []
    const hang =
      (name: string): Reviewer =>
      (_brief, signal) => {
        signal.addEventListener('abort', () => cut.push(name))
        return new Promise(() => undefined)
      }
    const revoke = Promise.withResolvers<AttorneyInvocation>()
    const run = await streaming(t, {
      '/rotate': hang('/rotate'),
      '/revoke': () => revoke.promise,
    })
    run.s.seal(stripped())
    run.s.seal(onPath(stripped(), REVOKE))
    await until('both reviews start', () => run.asked.length === 2)
    // A finding of another question leaves the review open (TP twin).
    run.session.findingSink.confirm(finding(ROTATE, 'sqli'))
    run.stream.onConfirmedOperation()
    assert.deepEqual(cut, [])
    run.session.findingSink.confirm(finding(ROTATE))
    run.stream.onConfirmedOperation()
    assert.deepEqual(cut, ['/rotate'])
    revoke.resolve(CONVICTS)
    await run.close()
    assert.equal(run.asked.length, 2, 'the confirmed operation is not argued again')
    assert.deepEqual(
      rows(run.s).map(r => [r.pathTemplate.endsWith('/revoke'), r.standing.kind]),
      [[true, 'standing']],
    )
    assert.equal(counted(run.session, 'policy.review.streamed.superseded'), 1)
  })

  test('it voids a conviction already given (live session, production binder)', async t => {
    const s = await closeScan(t)
    const { bodies, profile } = await modelServer(t, [submits(CONVICTS)])
    const session = s.open('ahead', undefined, { ...EDGES, profiles: [profile] })
    session.tier2Stream.start()
    s.seal(stripped())
    const turns = () => eventsOf(s, 'timeline.post_loop_review').map(e => JSON.stringify(e.detail))
    await until('the conviction is given', () => turns().some(d => d.includes('"verdict_given"')))
    assert.equal(bodies.length, 1)
    const { findingId } = session.findingSink.confirm(finding(ROTATE))
    session.close(DONE)
    await session.dispose()
    assert.equal(bodies.length, 1)
    assert.deepEqual(rows(s), [])
    assert.equal(s.leads()[0]?.supersededByFindingId, findingId)
    assert.equal(s.storage.run(s.runId).status, 'complete')
  })

  test('an advisory an earlier close recorded no longer stands', async t => {
    const s = await closeScan(t)
    s.seal(stripped())
    await s.closePaused(s.open(), async () => CONVICTS)
    assert.deepEqual(
      rows(s).map(r => r.standing.kind),
      ['standing'],
    )
    s.open().findingSink.confirm(finding(ROTATE))
    assert.deepEqual(
      rows(s).map(r => r.standing.kind),
      ['superseded'],
    )
  })
})

/** An action on one record of the very resource `ROTATE` names. */
const HISTORY = `${ROTATE}/7/history`

describe('3. the close reopens an early acquittal only for what it never saw', () => {
  const early = async (t: TestContext, reviewers: Readonly<Record<string, Reviewer>>) => {
    const run = await streaming(t, reviewers)
    run.s.seal(stripped())
    await until('the early review ends', () => run.answered() === 1)
    return run
  }

  test('TP: a denial recorded later reopens it once, and the second review is shown it', async t => {
    const run = await early(t, { '/rotate': (_b, _s, nth) => (nth === 1 ? ACQUITS : CONVICTS) })
    run.s.record(REFUSED)
    await run.close()
    const [first, second, ...more] = run.askedOf('/rotate')
    assert.ok(first && second)
    assert.equal(more.length, 0)
    assert.ok(!first.brief.caseFile.includes('refused_party=self'))
    assert.ok(second.brief.caseFile.includes('refused_party=self'))
    assert.deepEqual([first.duringScan, second.duringScan], [true, false])
    assert.equal(rows(run.s).length, 1)
    assert.equal(counted(run.session, 'policy.review.sibling_spans.reopened'), 1)
  })

  test('TP: a line only a later sibling cited reopens it once', async t => {
    const run = await early(t, { '/rotate': () => ACQUITS, '/history': () => CONVICTS })
    run.s.seal(onPath(stripped(), HISTORY))
    await until('the sibling is reviewed', () => run.answered() === 2)
    await run.close()
    assert.deepEqual(
      run.askedOf('/rotate').map(a => a.duringScan),
      [true, false],
    )
    assert.match(run.askedOf('/rotate')[1]!.brief.caseFile, /"src\/keys\.js" lines 2-2/)
    assert.equal(run.askedOf('/history').length, 1, 'its conviction read every pooled line')
  })

  /** A later witness by `viewer_a`, then a capsule that refutes the attempt of `member_a` the early review argued. */
  const moveToOtherWitness = (s: Scan): void => {
    s.seal(probedBy(stripped(), 'viewer_a'))
    s.seal(rejectedAs(stripped(), 'actor_role_not_below_required'))
  }

  test('TP: an acquittal never settles another witness its lead now argues', async t => {
    const run = await early(t, { '/rotate': (_b, _s, nth) => (nth === 1 ? ACQUITS : CONVICTS) })
    const [lead] = run.s.leads()
    moveToOtherWitness(run.s)
    await run.close()
    const [first, second, ...more] = run.askedOf('/rotate')
    assert.ok(lead && first && second)
    assert.equal(more.length, 0)
    assert.deepEqual([first.brief.leadId, second.brief.leadId], [lead.id, lead.id])
    assert.deepEqual([first.duringScan, second.duringScan], [true, false])
    // Neither a new denial nor a sibling reopened it: the other probe alone did.
    assert.ok(!second.brief.caseFile.includes('refused_party=self'))
    assert.equal(counted(run.session, 'policy.review.sibling_spans.reopened'), 0)
    assert.deepEqual(
      rows(run.s).map(r => r.standing.kind),
      ['standing'],
    )
    assert.deepEqual(reasonsOf(run.s), [])
  })

  test('CLEAN: the other witness acquitted too settles as one acquittal', async t => {
    const run = await early(t, { '/rotate': () => ACQUITS })
    moveToOtherWitness(run.s)
    await run.close()
    assert.equal(run.asked.length, 2)
    assert.deepEqual(rows(run.s), [])
    assert.deepEqual(reasonsOf(run.s), ['label_intentionally_open'])
  })

  test('CLEAN: neither a new witness nor a sibling citing the same line reopens it', async t => {
    const run = await early(t, { '/rotate': () => ACQUITS, '/history': () => ACQUITS })
    run.s.seal(probedBy(stripped(), 'viewer_a'))
    run.s.seal(onPath(stripped(), HISTORY))
    await until('the sibling is reviewed', () => run.answered() === 2)
    await run.close()
    assert.deepEqual(
      run.asked.map(a => [a.path, a.duringScan]),
      [
        ['/rotate', true],
        ['/history', true],
      ],
    )
    assert.deepEqual(reasonsOf(run.s), ['label_intentionally_open', 'label_intentionally_open'])
    assert.ok(run.s.abstained().every(e => typeof e.detail.acquittalKey === 'string'))
    assert.deepEqual(rows(run.s), [])
    assert.equal(counted(run.session, 'policy.review.sibling_spans.reopened'), 0)
  })
})

describe('4. one pass, streamed, at the close or offline', () => {
  test('the same evidence settles the same way on every path', async t => {
    const reviewers = { '/rotate': () => CONVICTS, '/revoke': () => ACQUITS }
    const seal = (s: Scan): void => {
      s.record(REFUSED)
      s.seal(stripped())
      s.seal(onPath(stripped(), REVOKE))
    }
    const settledOf = (s: Scan) => {
      const [end, ...others] = eventsOf(s, TIER2_JUDGED_EVENT.settled).map(e => e.detail)
      assert.ok(end)
      assert.equal(others.length, 0)
      const { leads, judged, argued, outcomes, spanClaims, observedDenialCount } = end
      return {
        ...{ leads, judged, argued, outcomes, observedDenialCount },
        rows: rows(s).map(r => [r.operationKey, r.citedSpans.map(c => [c.path, c.startLine])]),
      }
    }
    const streamed = await streaming(t, reviewers)
    seal(streamed.s)
    await until('both reviews end', () => streamed.answered() === 2)
    await streamed.close()

    // The same coordinator, never started: every review runs at the close.
    const atClose = await closeScan(t)
    seal(atClose)
    const session = Object.assign(atClose.open(), { routes: ROUTES, personas: PERSONAS })
    await atClose.close(session, 'complete', async brief => {
      const lead = atClose.leads().find(l => l.id === brief.leadId)!
      return lead.pathTemplate.endsWith('/rotate') ? CONVICTS : ACQUITS
    })
    assert.deepEqual(settledOf(streamed.s), settledOf(atClose))

    const replayed = await Promise.all(
      [streamed.s, atClose].map(s =>
        runPhase2Replay({
          db: join(s.storage.directory, 'kovo.sqlite'),
          ...{ repo: null, runId: s.runId, mode: { kind: 'dry_run' }, keepTmp: false },
          signal: new AbortController().signal,
        }),
      ),
    )
    const plans = replayed.map(
      ({ leads, sealedEffects, sourceOnly, refusedByReason, failure }) => ({
        ...{ leads, sealedEffects, sourceOnly, refusedByReason, failure },
      }),
    )
    assert.deepEqual(plans[0], plans[1])
    assert.equal(plans[0]!.failure, null)
    assert.equal(plans[0]!.leads, 2)
  })
})
