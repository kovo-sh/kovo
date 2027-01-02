/**
 * Rung-1 (<5s, `$0`, loopback model): a review the pass wall stopped is `wallExhausted`, never a host fault, even when the
 * deadline is read off the clock before the wall's own timer fires. Real faults stay `faultedLeads`.
 */
import { acquitsByPolicy, commitPolicyText } from './helpers/disclaimer-review.ts'
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { SwarmTurnRefusedError } from '../src/server/core/budgets/turn-gate.ts'
import { liveHostRuntime, type HostRuntime } from '../src/server/core/fx/host-runtime.ts'
import type { SwarmLlmPort } from '../src/server/engine/coding-swarm/swarm-llm-types.ts'
import { RunLimitError, runLimitErrorOf } from '../src/server/engine/run-limit-error.ts'
import { openReviewWall } from '../src/server/orchestration/pinned-repo-reviewer.ts'
import {
  isWallExhaustedError,
  orLimitEnd,
  ReviewWallExhaustedError,
} from '../src/server/orchestration/review-failure.ts'
import {
  TIER2_JUDGED_EVENT,
  type Tier2AttorneyBinder,
} from '../src/server/orchestration/run-session-judged.ts'
import {
  judgedSpanClaimMessagesOf,
  liveSpanClaimCheckOf,
} from '../src/server/orchestration/run-session-span-claims.ts'
import { BudgetExceededError, ProviderFailureError } from '../src/server/runtime/llm/provider.ts'
import { closeScan, stripped } from './helpers/close-scan.ts'
import { livePhase2Signal } from './helpers/branded-seams.ts'
import {
  close,
  liveBinder,
  modelServer,
  scripted,
  SHELL,
  type Scan,
} from './helpers/post-loop-close.ts'
import { NOTHING_READ } from './helpers/review-offer.ts'

const refusedBy = (cause: Error): Error => {
  const refusal = new SwarmTurnRefusedError('the run refused another LLM turn')
  refusal.cause = cause
  return refusal
}
const DURATION = (): Error => runLimitErrorOf('timed_out')

const WALL_ENDS: readonly (readonly [string, Error])[] = [
  ['a refused turn', refusedBy(DURATION())],
  ['a duration limit', DURATION()],
  ['the wall itself', new ReviewWallExhaustedError()],
]
const FAULTS: readonly (readonly [string, Error])[] = [
  ['a spent budget', new BudgetExceededError('budget exceeded')],
  ['a turn refused for budget', refusedBy(runLimitErrorOf('budget_exhausted'))],
  ['a turn refused by an abort', refusedBy(new RunLimitError('run_aborted', 'Run aborted.'))],
  ['a provider failure', new ProviderFailureError('stalled', { kind: 'stall' })],
  ['a store error', new Error('disk full')],
  ['an unexplained refusal', new SwarmTurnRefusedError('refused')],
]

test('only the duration limit and the wall itself are the wall', () => {
  for (const [name, error] of WALL_ENDS) assert.equal(isWallExhaustedError(error), true, name)
  for (const [name, error] of FAULTS) assert.equal(isWallExhaustedError(error), false, name)
})

test('the deadline aborts the wall on the tick that reads it, before its timer fires', () => {
  let now = 1_000
  const runtime: HostRuntime = {
    ...liveHostRuntime,
    wallNow: () => now,
    schedule: () => ({ dispose: () => undefined }), // the timer never fires
  }
  const wall = openReviewWall({ signal: livePhase2Signal(), runtime }, 500)
  now = wall.deadlineMs - 1
  wall.expireIfDue()
  assert.equal(wall.signal.aborted, false)
  now = wall.deadlineMs
  wall.expireIfDue()
  assert.equal(wall.signal.aborted, true)
  assert.ok(wall.signal.reason instanceof ReviewWallExhaustedError)
  wall.end()
})

const endOf = (s: Scan): Record<string, unknown> => {
  const [end, ...more] = s.storage
    .eventsAfter(s.runId, 0)
    .filter(e => e.kind === TIER2_JUDGED_EVENT.settled || e.kind === TIER2_JUDGED_EVENT.failed)
  assert.ok(end !== undefined && more.length === 0)
  return end.detail
}

const refusing = (error: Error): SwarmLlmPort => ({
  ...{ model: 'scripted', calls: () => 0, spendUsd: () => 0 },
  complete: async () => {
    throw error
  },
})

/** `error` stops the attorney, or the span-claim check of its acquittal, while the pass signal has not aborted. */
const STAGES = {
  attorney: (error: Error): Tier2AttorneyBinder =>
    scripted(() =>
      orLimitEnd(async () => {
        throw error
      }),
    ),
  fact_check: (error: Error): Tier2AttorneyBinder =>
    scripted(
      async () => acquitsByPolicy(),
      liveSpanClaimCheckOf(() => refusing(error), judgedSpanClaimMessagesOf, NOTHING_READ),
    ),
}

for (const [stage, binderOf] of Object.entries(STAGES))
  describe(`${stage}: a limit read before the wall signal aborts`, () => {
    const endWith = async (t: TestContext, error: Error) => {
      const s = await closeScan(t)
      commitPolicyText(s)
      s.seal(stripped())
      await close(s, input => {
        assert.equal(input.signal.aborted, false)
        return binderOf(error)(input)
      })
      return endOf(s)
    }

    for (const [name, error] of WALL_ENDS)
      test(`${name} is wall_exhausted`, async t => {
        const end = await endWith(t, error)
        assert.deepEqual([end['wallExhausted'], end['faultedLeads']], [1, []])
        assert.deepEqual(end['outcomes'], { 'unsettled.wall_exhausted': 1 })
      })

    for (const [name, error] of FAULTS)
      test(`${name} stays a fault`, async t => {
        const end = await endWith(t, error)
        assert.equal(end['wallExhausted'], 0)
        assert.deepEqual(end['outcomes'], { 'faulted.lead_fault': 1 })
        assert.equal((end['faultedLeads'] as readonly unknown[]).length, 1)
      })
  })

describe('the live reviewer over a clock that passes the deadline ahead of the timer', () => {
  const VERDICT = {
    text: '',
    calls: [
      {
        name: 'submit_verdict',
        arguments: acquitsByPolicy().args as Record<string, unknown>,
      },
    ],
  }

  for (const [stage, replies] of [
    ['attorney', [{ text: '', calls: [SHELL] }]],
    ['fact_check', [VERDICT]],
  ] as const)
    test(`${stage} settles wall_exhausted and the shared signal is aborted`, async t => {
      const { profile, bodies } = await modelServer(t, replies)
      const s = await closeScan(t)
      commitPolicyText(s)
      s.seal(stripped())
      const opened = s.open()
      let skewMs = 0
      const runtime: HostRuntime = {
        ...liveHostRuntime,
        wallNow: () => liveHostRuntime.wallNow() + skewMs,
      }
      const session = Object.create(opened, {
        graph: { value: Object.create(opened.graph, { runtime: { value: runtime } }) },
      }) as typeof opened
      const jump = (): void => void (skewMs = 24 * 3_600_000)
      let signal: AbortSignal | null = null
      const binder: Tier2AttorneyBinder = input => {
        signal = input.signal
        const bound = liveBinder(profile, () => {
          jump() // the attorney's command outlives the deadline
          return ''
        })(input)
        assert.ok(bound.kind === 'bound')
        const { argue, spanClaims } = bound.port
        const verify: typeof spanClaims.verify = (...call) => {
          jump()
          return spanClaims.verify(...call)
        }
        return { ...bound, port: { argue, spanClaims: { verify } } }
      }
      await close(s, binder, { session })
      const end = endOf(s)
      assert.deepEqual([end['wallExhausted'], end['faultedLeads']], [1, []])
      assert.equal(bodies.length, 1, 'no turn is sent past the deadline')
      assert.ok(signal!.reason instanceof ReviewWallExhaustedError)
    })
})
