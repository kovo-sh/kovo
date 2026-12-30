/**
 * Rung 1 (hermetic, `$0`): the close reads on from what the streaming review read, and lets the event loop turn while it
 * plans. Real session, real `Store`, sealed capsules and recorded exchanges; only the reviewer is scripted.
 *   1. a close over the scan's history settles the leads, choices and briefs of one that read the whole run anew, whatever
 *      was sealed, recorded or confirmed after the last streaming pass, and it reads none of the old rows again;
 *   2. a close that begins in the middle of a streaming pass waits for it, and loses or repeats no attempt;
 *   3. the event loop turns while the evidence is read, the choices are settled and the briefs are built;
 *   4. an abort that lands in one of those turns starts no pass.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { drained, inSlices } from '../src/server/core/async/sliced-steps.ts'
import { brandPhase2AbortSignal } from '../src/server/core/lifecycle/phase-signals.ts'
import { UNRECORDED_REVIEW } from '../src/server/observability/post-loop-review.ts'
import { readRunEvidence, type RunEvidence } from '../src/server/orchestration/run-evidence.ts'
import {
  closeRunSession,
  startPostLoopReview,
} from '../src/server/orchestration/run-session-close.ts'
import {
  acquittedKeysOf,
  convictedKeysOf,
  judgedRoutesOf,
  observedDenialsReaderOf,
  sealedEffectsOf,
  startTier2JudgedPass,
  TIER2_JUDGED_EVENT,
  type ReviewedRun,
} from '../src/server/orchestration/run-session-judged.ts'
import { reconcileOpenLeads } from '../src/server/orchestration/run-session-leads.ts'
import {
  createStreamingTier2Coordinator,
  TIER2_STREAM_FAULT_EVENT,
} from '../src/server/orchestration/streaming-tier2-coordinator.ts'
import { planTier2JudgedPass } from '../src/server/orchestration/tier2-judged-plan.ts'
import type { RepoIntakePin } from '../src/server/verify/policy-corroboration/intake-pin.ts'
import {
  prepare,
  prepareInSteps,
  type IntakePass,
} from '../src/server/verify/policy-corroboration/prepared-pass.ts'
import {
  closeScan,
  onPath,
  probedBy,
  REVOKE,
  stripped,
  type RecordedHit,
} from './helpers/close-scan.ts'
import { committedFinding } from './helpers/committed-finding.ts'
import { backendOf, scripted, type Scan, type Session } from './helpers/post-loop-close.ts'
import { LIST, ORIGIN, PERSONAS, ROTATE } from './helpers/review-lead-premise-fixture.ts'

const INVITE = '/api/orgs/org-a/invites/send'
const ARCHIVE = '/api/orgs/org-a/keys/archive'
const HEAD_SHA = 'a'.repeat(40)
const INTAKE = {
  kind: 'pinned',
  repo: { intakeHeadSha: HEAD_SHA },
} as unknown as RepoIntakePin
const DECODED = 'seam.evidence.capsules_decoded'
const ROW_DECODED = 'seam.lead.wire_rows_decoded'
const DONE = {
  ...({ workerStatus: 'complete', workerOutcome: 'done', turnsUsed: 1 } as const),
  ...({ partialReport: true, runStatus: 'complete', threatModel: null, sweep: null } as const),
}
const ROUTES = [LIST, ROTATE, REVOKE, INVITE, ARCHIVE].flatMap(path =>
  ['GET', 'POST'].map(method => {
    const pathTemplate = path.replace('org-a', '{orgId}')
    return { method, pathTemplate, origin: ORIGIN, routeKey: `${method} ${pathTemplate}` }
  }),
)
const hit = (who: string, status: number, over: Partial<RecordedHit> = {}): RecordedHit => ({
  ...{ who, status, method: 'GET', path: LIST },
  response: status === 200 ? '{"id":"k1","label":"nightly"}' : '{"error":"forbidden"}',
  ...over,
})
const counted = ({ graph }: Session, name: string): number =>
  (graph.trace.snapshot() as Record<string, number>)[name] ?? 0
const eventsOf = (s: Scan, kind: string) => s.storage.eventsOfKinds(s.runId, [kind])

async function until(what: string, ready: () => boolean): Promise<void> {
  const deadline = performance.now() + 10_000
  while (!ready()) {
    assert.ok(performance.now() < deadline, `never happened: ${what}`)
    await new Promise(resolve => setTimeout(resolve, 5))
  }
}

/** A session whose own stream is a coordinator with a scripted reviewer that abstains. */
async function streaming(t: TestContext) {
  const s = await closeScan(t)
  const session = Object.assign(
    s.open('ahead', undefined, { backend: backendOf(() => ''), profiles: [] }),
    { routes: ROUTES, personas: PERSONAS },
  )
  const asked: string[] = []
  const stream = createStreamingTier2Coordinator(
    session,
    scripted(async ({ leadId }) => {
      asked.push(s.leads().find(l => l.id === leadId)!.pathTemplate)
      return { kind: 'no_verdict', detail: 'scripted abstain' }
    }),
  )
  Object.defineProperty(session, 'tier2Stream', { value: stream })
  t.after(() => stream.dispose())
  return { s, session, stream, asked }
}

/** Everything the review argues over `evidence`: its leads, what each is argued on, and every brief as it is sent. */
async function plannedOver(
  session: Session,
  evidence: RunEvidence,
  leadSet: ReviewedRun['leadSet'],
) {
  assert.ok(leadSet.kind === 'reconciled')
  const { leads, settledChoices } = await planTier2JudgedPass(
    session,
    { leadSet, evidence, timeline: UNRECORDED_REVIEW },
    leadSet.leads,
    INTAKE,
  )
  const routes = judgedRoutesOf(session)
  const pass = {
    ...{ repo: { intakeHeadSha: HEAD_SHA } as IntakePass['repo'], leads, settledChoices },
    snapshotOf: (_lead: unknown, witness: Parameters<RunEvidence['snapshotOf']>[0]) =>
      evidence.snapshotOf(witness),
    observedDenialsOf: observedDenialsReaderOf(session, evidence, routes),
    source: {
      boardLeads: [],
      acquitted: acquittedKeysOf(session),
      convicted: convictedKeysOf(session),
      routes,
    },
    ...{ effects: sealedEffectsOf(session), authority: evidence.authority },
    secrets: session.secrets,
  }
  // A draw that names its own position: a draw taken out of order changes a label or an alias.
  const drawing = () => {
    let n = 0
    return (bound: number) => (n += 7) % bound
  }
  const briefed = await inSlices(prepareInSteps(pass, drawing()))
  assert.deepEqual(briefed, prepare(pass, drawing()), 'in slices or at once')
  return { leads, choices: [...settledChoices.values()], briefed, sealed: evidence.sealed() }
}

describe('1. a close over the scan history equals one that read the whole run', () => {
  test('with attempts, exchanges and a confirmation newer than the last streaming pass', async t => {
    const { s, session, stream, asked } = await streaming(t)
    stream.start()
    s.record([hit('member_a', 403), hit('owner_a', 200)])
    for (const path of [ROTATE, REVOKE, ARCHIVE]) s.seal(onPath(stripped(), path))
    await until('the scan reviews all three', () => asked.length === 3)
    assert.deepEqual([counted(session, DECODED), counted(session, ROW_DECODED)], [3, 2])

    // All of it after the last pass, and in the very turn the close begins in.
    s.record([
      hit('viewer_a', 403, { forkId: 'fork-1' }),
      hit('owner_a', 200, { method: 'POST', path: REVOKE, request: '{"id":"k1"}' }),
    ])
    s.seal(onPath(stripped(), INVITE))
    // The probe exchange of a lead already reviewed, under another oracle: one of the two folds.
    s.seal({ ...onPath(stripped(), REVOKE), oracle: 'intra_tenant_rbac' })
    s.seal(probedBy(stripped(), 'viewer_a'))
    session.findingSink.confirm(committedFinding({ path: ARCHIVE, exchangeIds: ['elsewhere'] }))

    let compared = 0
    await closeRunSession(
      session,
      DONE,
      () => undefined,
      null,
      async (_s, { evidence, leadSet }) => {
        assert.ok(leadSet.kind === 'reconciled')
        assert.equal(counted(session, DECODED), 6, 'the settlement decoded the new attempts alone')
        const warm = await plannedOver(session, evidence, leadSet)
        assert.equal(counted(session, ROW_DECODED), 4, 'the plan decoded the new exchanges alone')

        const fresh = readRunEvidence(session.graph, s.runId, session.confirmedOperations)
        const leads = reconcileOpenLeads(session.graph, session.run, fresh)
        const cold = await plannedOver(session, fresh, { kind: 'reconciled', leads })
        assert.deepEqual(leadSet.leads, leads)
        assert.deepEqual(warm, cold)
        fresh.release()

        const pathsOf = (ls: typeof leads) => new Set(ls.map(l => l.pathTemplate.split('/').at(-1)))
        assert.deepEqual(pathsOf(leads), new Set(['rotate', 'revoke', 'send']), 'one is confirmed')
        assert.ok(warm.leads.length < leads.length, 'a lead folded')
        assert.equal(warm.briefed.briefed.length, warm.leads.length)
        compared += 1
      },
    )
    assert.equal(compared, 1)
    assert.deepEqual(eventsOf(s, 'seam.close.step_failed'), [])
    assert.equal(s.storage.run(s.runId).status, 'complete')
  })
})

describe('2. a close in the middle of a streaming pass', () => {
  test('waits for the pass, then loses and repeats no attempt', async t => {
    const { s, session, stream, asked } = await streaming(t)
    const { trace } = session.graph
    const count = trace.count.bind(trace)
    const paths = [ROTATE, REVOKE, INVITE]
    let closed: Promise<void> | null = null
    trace.count = (name, by) => {
      count(name, by)
      // The pass is inside its first capsule: its history is half written.
      if (name !== DECODED || closed !== null) return
      s.seal(onPath(stripped(), ARCHIVE))
      closed = closeRunSession(
        session,
        DONE,
        () => undefined,
        null,
        (_s, reviewed, parent, released) => stream.drainAndFinalize(reviewed, parent, released),
      )
      assert.ok(closed !== null, 'the close waits')
      assert.equal(eventsOf(s, 'v9.lead.settled').length, 0, 'nothing settles inside the pass')
    }
    s.record([hit('member_a', 403), hit('owner_a', 200)])
    for (const path of paths) s.seal(onPath(stripped(), path))
    stream.start()
    await until('the close began', () => closed !== null)
    await closed
    assert.equal(counted(session, DECODED), 4, 'each attempt is decoded once')
    assert.deepEqual(
      asked.map(p => p.split('/').at(-1)).toSorted(),
      ['archive', 'revoke', 'rotate', 'send'],
      'each operation is argued once',
    )
    assert.equal(eventsOf(s, 'v9.lead.settled')[0]?.detail['evaluated'], 4)
    for (const kind of [TIER2_STREAM_FAULT_EVENT, 'seam.close.step_failed'])
      assert.deepEqual(eventsOf(s, kind), [])
  })

  test('the history is handed over whole, once, and no pass starts after it', async t => {
    const { s, session, stream, asked } = await streaming(t)
    stream.start()
    s.seal(stripped())
    await until('the scan reviews it', () => asked.length === 1)
    const taken = await stream.handOverHistory()
    assert.deepEqual([taken.capsules.length, taken.tally.read], [1, 1])
    s.seal(onPath(stripped(), REVOKE))
    await new Promise(resolve => setTimeout(resolve, 30))
    assert.equal(counted(session, DECODED), 1)
    assert.equal((await stream.handOverHistory()).capsules.length, 0)
  })
})

/** Holds the event loop longer than one slice. */
function burn(): void {
  const until = performance.now() + 110
  while (performance.now() < until);
}

/** What happened in order: every slow step by its phase, and every turn the event loop took. */
function watched(t: TestContext) {
  const log: string[] = []
  let isOver = false
  const turn = (): void => {
    log.push('turn')
    if (!isOver) setImmediate(turn)
  }
  setImmediate(turn)
  t.after(() => (isOver = true))
  const slow = (phase: string): void => {
    log.push(phase)
    burn()
  }
  const turnsWithin = (phase: string): number =>
    log.slice(log.indexOf(phase), log.lastIndexOf(phase)).filter(e => e === 'turn').length
  return { slow, turnsWithin }
}

/**
 * Runs `step` each time the choices of one operation are settled: `sealedEffectsOf` reads the session's run once for each.
 * Returns how to stop.
 */
function onEachChoice(session: Session, step: () => void): () => void {
  const { run } = session
  Object.defineProperty(session, 'run', {
    ...{ configurable: true, enumerable: true },
    get: () => {
      if (new Error().stack?.includes(sealedEffectsOf.name)) step()
      return run
    },
  })
  return () =>
    void Object.defineProperty(session, 'run', {
      ...{ configurable: true, enumerable: true, writable: true },
      value: run,
    })
}

describe('3. the event loop turns', () => {
  test('inSlices: a short run is done at once, a long one turns and ends on the same value', async t => {
    const { slow, turnsWithin } = watched(t)
    function* steps(isLong: boolean): Generator<void, number> {
      for (let n = 0; n < 3; n += 1) {
        if (isLong) slow('step')
        yield
      }
      return 7
    }
    assert.equal(inSlices(steps(false)), 7)
    assert.equal(drained(steps(false)), 7)
    const long = inSlices(steps(true))
    assert.ok(long instanceof Promise)
    assert.equal(await long, 7)
    assert.ok(turnsWithin('step') >= 2)
  })

  test('inSlices: a step that throws after a turn rejects', async () => {
    function* steps(): Generator<void> {
      burn()
      yield
      throw new Error('disk I/O error')
    }
    await assert.rejects(async () => inSlices(steps()), /disk I\/O error/)
  })

  test('while the attempts, the exchanges, the choices and the briefs are read', async t => {
    const s = await closeScan(t)
    s.record([hit('member_a', 403), hit('owner_a', 200), hit('viewer_a', 403)])
    for (const path of [ROTATE, REVOKE, INVITE]) s.seal(onPath(stripped(), path))
    const session = Object.assign(s.open(), { routes: ROUTES, personas: PERSONAS })
    const { slow, turnsWithin } = watched(t)
    const { trace } = session.graph
    const count = trace.count.bind(trace)
    trace.count = (name, by) => {
      count(name, by)
      if (name === DECODED || name === ROW_DECODED) slow(name)
    }
    const stopChoices = onEachChoice(session, () => slow('choice'))
    const closed = closeRunSession(
      session,
      DONE,
      () => undefined,
      null,
      (own, reviewed, parent, released) =>
        startPostLoopReview(
          own,
          reviewed,
          (rs, plan, intake, wall) => {
            stopChoices()
            // Without the choices every brief settles its own lead, one slow capsule each.
            plan.settledChoices.clear()
            const snapshotOf: RunEvidence['snapshotOf'] = witness => {
              slow('brief')
              return plan.evidence.snapshotOf(witness)
            }
            const evidence = { ...plan.evidence, snapshotOf }
            const abstains = scripted(async () => ({ kind: 'no_verdict', detail: 'abstain' }))
            return startTier2JudgedPass(rs, { ...plan, evidence }, intake, wall, abstains)
          },
          parent,
          released,
        ),
    )
    assert.ok(closed instanceof Promise)
    assert.equal(s.storage.run(s.runId).status, 'running')
    await closed
    for (const phase of [DECODED, ROW_DECODED, 'choice', 'brief'])
      assert.ok(turnsWithin(phase) >= 2, `${phase}: the loop turned between its steps`)
    assert.equal(s.abstained().length, 3, 'every lead is argued and settled')
    assert.equal(s.storage.run(s.runId).status, 'complete')
    assert.deepEqual(eventsOf(s, 'seam.close.step_failed'), [])
  })
})

test('4. an abort while the pass is planned starts none', async t => {
  const s = await closeScan(t)
  for (const path of [ROTATE, REVOKE]) s.seal(onPath(stripped(), path))
  const session = Object.assign(s.open(), { routes: ROUTES, personas: PERSONAS })
  const evidence = readRunEvidence(session.graph, s.runId, session.confirmedOperations)
  t.after(() => evidence.release())
  const leads = reconcileOpenLeads(session.graph, session.run, evidence)
  assert.equal(leads.length, 2)
  const stop = new AbortController()
  onEachChoice(session, () => stop.abort(new Error('the operator stopped the run')))
  await startPostLoopReview(
    session,
    { leadSet: { kind: 'reconciled', leads }, evidence, timeline: UNRECORDED_REVIEW },
    async () => assert.fail('an aborted review starts no pass'),
    brandPhase2AbortSignal(stop.signal),
    Promise.resolve(),
  )
  assert.ok(stop.signal.aborted)
  assert.deepEqual(
    eventsOf(s, TIER2_JUDGED_EVENT.skipped).map(e => e.detail),
    [{ reason: 'aborted_before_review' }],
  )
})
