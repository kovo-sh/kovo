/**
 * Rung 1 (hermetic, `$0`): cutting one Tier 2 review mid-call ends that review alone. Real session, `Store`, git intake,
 * reviewer binder, turn driver and provider transport; a loopback server stands in for the model.
 *   1. the streaming coordinator cuts a confirmed operation's review: a later review and the close pass still finish;
 *   2. a direct per-review abort leaves the review beside it, the next one and a span-claim check served;
 *   3. clean twin: an abort of the pass itself still stops every review, the open one and each one after it.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, test, type TestContext } from 'node:test'
import { prepareCalls, serverResponseSink, writeSseReply } from '../scripts/lib/synth-llm/wire.ts'
import { SwarmTurnRefusedError } from '../src/server/core/budgets/turn-gate.ts'
import { brandPhase2AbortSignal } from '../src/server/core/lifecycle/phase-signals.ts'
import type { LiveRunSessionClose } from '../src/server/engine/live-adapters.ts'
import { RunLimitError } from '../src/server/engine/run-limit-error.ts'
import { UNRECORDED_REVIEW } from '../src/server/observability/post-loop-review.ts'
import { UNWATCHED_FACT_CHECK } from '../src/server/observability/post-loop-verdict-records.ts'
import { bindPinnedRepoReviewer } from '../src/server/orchestration/pinned-repo-reviewer.ts'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import { judgedSpanClaimMessagesOf } from '../src/server/orchestration/run-session-span-claims.ts'
import { TIER2_STREAM_FAULT_EVENT } from '../src/server/orchestration/streaming-tier2-coordinator.ts'
import { NOTHING_OMITTED } from '../src/server/verify/policy-corroboration/omitted-exchange-tools.ts'
import { pinRepoIntake } from '../src/server/verify/policy-corroboration/span-attestor.ts'
import { releaseRepoIntake } from '../src/server/verify/policy-corroboration/intake-pin.ts'
import { SPAN_CLAIM_TOOL_NAME } from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import { livePhase2Signal } from './helpers/branded-seams.ts'
import { closeScan, onPath, REVOKE, stripped } from './helpers/close-scan.ts'
import { committedFinding } from './helpers/committed-finding.ts'
import { backendOf, CONVICTS, type Scan } from './helpers/post-loop-close.ts'
import { BARE_PROBE } from './helpers/review-offer.ts'
import { ROTATE } from './helpers/review-lead-premise-fixture.ts'
import { synthProfile } from './helpers/synth-turn-driver.ts'
import { withEnv } from './helpers/with-env.ts'

const DONE: LiveRunSessionClose = {
  ...{ workerStatus: 'complete', workerOutcome: 'done', turnsUsed: 1, partialReport: true },
  ...{ runStatus: 'complete', threatModel: null, sweep: null },
}
const HISTORY = `${ROTATE}/7/history`

/** Resolves once `ready`; a condition that never holds fails the test. */
async function until(what: string, ready: () => boolean): Promise<void> {
  const deadline = performance.now() + 10_000
  while (!ready()) {
    assert.ok(performance.now() < deadline, `never happened: ${what}`)
    await new Promise(resolve => setTimeout(resolve, 5))
  }
}

/** One request the model got; `cut`: the client dropped it before an answer. */
interface Asked {
  readonly body: string
  cut: boolean
}

/** A loopback model that convicts every case, except that it never answers a request `hangs` holds for. */
async function model(t: TestContext, hangs: (asked: Asked, nth: number) => boolean) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1' })
  const asked: Asked[] = []
  const server = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (chunk: Buffer) => chunks.push(chunk))
    req.on('end', () => {
      const one: Asked = { body: Buffer.concat(chunks).toString('utf8'), cut: false }
      const seq = asked.push(one) - 1
      res.on('close', () => (one.cut = !res.writableEnded))
      if (hangs(one, seq)) return
      assert.ok(CONVICTS.kind === 'submitted')
      const call = one.body.includes(SPAN_CLAIM_TOOL_NAME)
        ? { name: SPAN_CLAIM_TOOL_NAME, arguments: { contradictions: [], verdict: 'consistent' } }
        : { name: 'submit_verdict', arguments: CONVICTS.args as Record<string, unknown> }
      const wire = {
        ...{ responseId: `resp_${seq}`, model: 'kovo-synth', text: '' },
        calls: prepareCalls([call], seq),
        usage: { input: 10, output: 5, cached: 0 },
      }
      void writeSseReply(serverResponseSink(res), wire, undefined, { sleep: async () => undefined })
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => {
    server.closeAllConnections()
    server.close()
    env[Symbol.dispose]()
  })
  const baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}/v1`
  const profile = synthProfile({ baseUrlFor: () => baseUrl } as never, 's', 'synth', 100)
  return { asked, edges: { backend: backendOf(() => ''), profiles: [profile] } }
}

const eventsOf = (s: Scan, kind: string) =>
  s.storage.eventsAfter(s.runId, 0).filter(e => e.kind === kind)

test('1. a superseded streamed review leaves a later review and the close pass their verdicts', async t => {
  const s = await closeScan(t)
  const { asked, edges } = await model(t, (_one, nth) => nth === 0)
  const session = s.open('ahead', undefined, edges)
  session.tier2Stream.start()
  s.seal(stripped())
  await until('the first review is mid-call', () => asked.length === 1)
  session.findingSink.confirm(committedFinding({ path: ROTATE, exchangeIds: ['elsewhere'] }))
  await until('its call is cut', () => asked[0]!.cut)

  s.seal(onPath(stripped(), REVOKE))
  const checked = () =>
    eventsOf(s, 'timeline.post_loop_review').filter(e =>
      JSON.stringify(e.detail).includes('"fact_check_ended"'),
    ).length
  await until('the sibling is argued and checked', () => checked() === 1)
  assert.equal(session.closed, false)

  s.seal(onPath(stripped(), HISTORY)) // argued by the close pass, on the same reviewer
  session.close(DONE)
  await session.dispose()
  assert.equal(asked.length, 5, 'the cut call, then a verdict and a check for each other operation')
  const rows = s.storage.listPolicyCorroboratedAssessmentsForRun(s.runId)
  assert.deepEqual(rows.map(r => [r.pathTemplate.split('/').at(-1), r.standing.kind]).sort(), [
    ['history', 'standing'],
    ['revoke', 'standing'],
  ])
  const [end, ...more] = eventsOf(s, TIER2_JUDGED_EVENT.settled)
  assert.ok(end !== undefined && more.length === 0)
  assert.deepEqual(end.detail['faultedLeads'], [])
  assert.deepEqual(eventsOf(s, TIER2_STREAM_FAULT_EVENT), [])
  assert.equal(s.storage.run(s.runId).status, 'complete')
})

describe('one bound reviewer', () => {
  const reviewerOver = async (t: TestContext, hangs: Parameters<typeof model>[1]) => {
    let release = async (): Promise<void> => undefined
    t.after(() => release()) // registered first, so it runs before the store closes
    const s = await closeScan(t)
    const { asked, edges } = await model(t, hangs)
    const session = s.open('ahead', undefined, edges)
    const pin = await pinRepoIntake(
      session.repoDir!,
      session.intakeSnapshotParent,
      livePhase2Signal(),
    )
    assert.ok(pin.kind === 'pinned')
    const pass = new AbortController()
    const bound = bindPinnedRepoReviewer({
      ...{ session, repo: pin.repo, leadCount: 2, timeline: UNRECORDED_REVIEW },
      config: { kind: 'run_pool' },
      signal: brandPhase2AbortSignal(pass.signal),
      ...{ deadlineMs: Date.now() + 600_000, maxWallMs: 600_000 },
      expireWallIfDue: () => undefined,
      ...{ reviewerId: 'tier2-attorney', sandboxCloseFailedEvent: 'test.close_failed' },
    })
    assert.ok(bound.kind === 'bound')
    release = async () => {
      await bound.close()
      releaseRepoIntake(pin)
    }
    const review = (leadId: string, own = new AbortController().signal) =>
      bound.review<'verdict' | 'unfinished'>(
        {
          ...{ leadId, system: 'Review the source.', caseFile: `Case ${leadId}.`, priorBodies: [] },
          ...NOTHING_OMITTED,
          verdictTool: {
            ...{ name: 'submit_verdict', description: 'Submit.' },
            parameters: { type: 'object', properties: {} },
          },
        },
        {
          submit: () => ({ kind: 'accepted', end: 'verdict' }),
          turnEnded: () => undefined,
          exchangeRead: () => undefined,
          unfinished: () => 'unfinished',
        },
        AbortSignal.any([pass.signal, own]),
      )
    const check = () =>
      bound.spanClaimsOf(judgedSpanClaimMessagesOf).verify(
        {
          review: { kind: 'sealed_effect', probe: BARE_PROBE },
          ...{ violationCase: 'Any member is served.', steelmanDefense: 'None.' },
          platformGlobalAuthority: 'none',
          executedBranchData: 'tenant_private_or_state_change',
          executedBranchPolicy: 'restricted_or_bypassed',
          restrictionBasis: 'same_entity_read_restricted',
          requirementBasis: 'executable_production_code',
          kind: 'conviction',
          effectDataClass: 'metadata',
          readImpact: 'settled_by_wire',
          citedSpans: [],
        },
        pass.signal,
        UNWATCHED_FACT_CHECK,
      )
    return { asked, pass, review, check }
  }
  const isAbort = (error: unknown): boolean =>
    error instanceof RunLimitError && error.code === 'run_aborted'
  /** The open review ends as a refused turn, interrupted (never a host fault or a spent limit). */
  const isCutTurn = (error: unknown): boolean =>
    error instanceof SwarmTurnRefusedError && isAbort(error.cause)

  test('2. its per-review signal cuts one review; the pass goes on', async t => {
    const run = await reviewerOver(t, one => one.body.includes('Case cut.'))
    const cut = new AbortController()
    const open = assert.rejects(run.review('cut', cut.signal), isCutTurn)
    await until('the review is mid-call', () => run.asked.length === 1)
    const beside = run.review('beside')
    cut.abort(new Error('Tier 1 confirmed the operation'))
    await open
    assert.equal(await beside, 'verdict')
    assert.equal(await run.review('after'), 'verdict')
    assert.deepEqual(await run.check(), { kind: 'consistent' })
    assert.equal(run.asked.length, 4, 'the cut call is not sent again')
  })

  test('3. CLEAN: the signal of the pass cuts the open review and refuses every later one', async t => {
    const run = await reviewerOver(t, () => true)
    const open = assert.rejects(run.review('open'), isCutTurn)
    await until('the review is mid-call', () => run.asked.length === 1)
    run.pass.abort(new Error('operator stop'))
    await open
    await assert.rejects(run.review('after'), isAbort)
    await assert.rejects(run.check(), isCutTurn)
    assert.equal(run.asked.length, 1, 'nothing is sent after the abort')
  })
})
