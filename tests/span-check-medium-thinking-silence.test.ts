/**
 * Rung 1 (<5s, `$0`, simulated time): a `medium`-thinking judge that is silent for 40s before its one report is served,
 * not cut. Its windows are at least its tier's floor, never the fast tier's, and a contradicted claim is still withheld.
 */
import assert from 'node:assert/strict'
import { after, describe, test, type TestContext } from 'node:test'
import { createStallCreditedRunTimeHorizon } from '../src/server/engine/coding-swarm/seam-contracts.ts'
import { createSeamLlmPort } from '../src/server/engine/coding-swarm/seam-llm-port.ts'
import { createV9TurnDriver } from '../src/server/engine/live-turn-driver.ts'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import {
  judgedSpanClaimMessagesOf,
  liveSpanClaimCheckOf,
} from '../src/server/orchestration/run-session-span-claims.ts'
import {
  MEDIUM_THINKING_NO_TOKEN_WATCHDOG_MS,
  resolveProviderRuntimePolicy,
  type ProviderCallPurpose,
} from '../src/server/provider-runtime-policy.ts'
import type { AttorneyPort } from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import { SPAN_CLAIM_TOOL_NAME } from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import { closeScan, stripped } from './helpers/close-scan.ts'
import {
  acquitsByPolicy,
  commitPolicyText,
  DISCLAIMS,
  POLICY_BOUNDARY,
  TEXT_HELD,
  TEXT_REFUSED,
} from './helpers/disclaimer-review.ts'
import { close, scripted, type Scan } from './helpers/post-loop-close.ts'
import { withEnv } from './helpers/with-env.ts'
import { createSimProvider, createSimTapes } from './sim/sim-provider.ts'
import { createSimRuntime } from './sim/sim-runtime.ts'
import { NOTHING_READ } from './helpers/review-offer.ts'

const env = withEnv({
  KOVO_OFFLINE: undefined,
  KOVO_NETWORK_FIXTURE: undefined,
  KOVO_PROVIDER_NO_TOKEN_MS: undefined,
})
after(() => env[Symbol.dispose]())

const NEVER = new AbortController().signal
const HOUR_MS = 3_600_000
const SILENCE_MS = 40_000

describe('judge windows per thinking tier', () => {
  const policyOf = (thinkingLevel: 'off' | 'medium' | 'high', purpose: ProviderCallPurpose) =>
    resolveProviderRuntimePolicy({ model: 'm', thinkingLevel }, { purpose, env: {} })
  const windowsOf = (...at: Parameters<typeof policyOf>) => {
    const { firstEventTimeoutMs, idleTimeoutMs, totalTimeoutMs } = policyOf(...at)
    return [firstEventTimeoutMs, idleTimeoutMs, totalTimeoutMs]
  }

  test('fast keeps each judge’s own short windows', () => {
    assert.deepEqual(windowsOf('off', 'dedupe-judge'), [30_000, 30_000, 45_000])
    assert.deepEqual(windowsOf('off', 'approval-safety-judge'), [20_000, 20_000, 30_000])
  })

  for (const purpose of ['dedupe-judge', 'approval-safety-judge'] as const)
    test(`${purpose}: medium gets its tier floor, under the worker's total; reasoning is unchanged`, () => {
      const medium = policyOf('medium', purpose)
      assert.equal(medium.timeoutTier, 'medium')
      assert.deepEqual(windowsOf('medium', purpose), [45_000, 60_000, 180_000])
      assert.equal(medium.noTokenWatchdogMs, MEDIUM_THINKING_NO_TOKEN_WATCHDOG_MS)
      assert.ok(medium.firstEventTimeoutMs >= medium.noTokenWatchdogMs)
      const worker = policyOf('medium', 'worker')
      assert.equal(worker.totalTimeoutMs, 600_000)
      assert.ok(medium.totalTimeoutMs < worker.totalTimeoutMs)
      assert.deepEqual(windowsOf('high', purpose), [60_000, 90_000, 240_000])
    })
})

describe('a scan closed for real over a medium judge', () => {
  type Report = Readonly<Record<string, unknown>>
  const CONTRADICTED: Report = {
    contradictions: [
      { claim: 'the text is silent', opposingQuote: POLICY_BOUNDARY, line: 'SECURITY.md:3' },
    ],
    verdict: 'contradicted',
  }

  /** The production check over the production turn driver; only the model behind the socket and the clock are simulated. */
  const simulatedCheckOf = (s: Scan, report: Report, silenceMs: number) => {
    const runtime = createSimRuntime(1)
    const provider = createSimProvider({
      ...{ seed: 1, latency: createSimTapes(1).latency, runtime },
      profiles: [
        {
          id: 'only',
          fault: () =>
            silenceMs === 0 ? undefined : { http: { kind: 'ttfb_stall', ms: silenceMs } },
        },
      ],
      brain: () => ({
        ...{ kind: 'tool_calls', label: 'report' },
        calls: [{ name: SPAN_CLAIM_TOOL_NAME, arguments: report }],
      }),
    })
    const pool = provider.profiles.map(p => ({ ...p, thinkingLevel: 'medium' as const }))
    const check = liveSpanClaimCheckOf(
      (tools, signal) =>
        createSeamLlmPort(
          {
            turnDriver: createV9TurnDriver({
              ...{ runtime, storage: s.storage, providerSeams: provider.seams, signal },
              ...{ run: s.storage.run(s.runId), pool, secrets: [] },
              metrics: { costUsd: 0, tokens: 0, terminationReason: 'completed' },
              horizon: createStallCreditedRunTimeHorizon({
                ...{ baseDeadlineMs: runtime.wallNow() + HOUR_MS, maxDurationMs: HOUR_MS },
                ...{ signal: NEVER, runtime },
              }),
              ...{ checkRunLimit: () => null, assertRunLimit: () => undefined },
              ...{ tools, purpose: 'dedupe-judge', maxTransportRetries: 0 },
            }),
            ...{ model: pool[0]!.model, contextWindow: pool[0]!.contextWindow },
          },
          () => undefined,
        ),
      judgedSpanClaimMessagesOf,
      NOTHING_READ,
    )
    const spanClaims: AttorneyPort['spanClaims'] = {
      verify: (...args) => runtime.run(() => check.verify(...args)),
    }
    return { spanClaims, provider, elapsedMs: () => runtime.monotonicNow() }
  }

  const settledOver = async (t: TestContext, report: Report, silenceMs: number) => {
    const s = await closeScan(t)
    commitPolicyText(s)
    s.seal(stripped())
    const { spanClaims, provider, elapsedMs } = simulatedCheckOf(s, report, silenceMs)
    await close(
      s,
      scripted(async () => acquitsByPolicy(), spanClaims),
    )
    const end = s.storage
      .eventsAfter(s.runId, 0)
      .find(e => e.kind === TIER2_JUDGED_EVENT.settled || e.kind === TIER2_JUDGED_EVENT.failed)
    assert.equal(provider.requests.length, 1, 'served by its first request, never cut and re-sent')
    assert.ok(elapsedMs() >= silenceMs, `${elapsedMs()}`)
    assert.deepEqual(end?.detail['faultedLeads'], [])
    return end?.detail['outcomes']
  }

  test('TP: consistent after 40s of silence records the verdict', async t => {
    assert.deepEqual(await settledOver(t, DISCLAIMS, SILENCE_MS), TEXT_HELD)
  })

  for (const silenceMs of [0, SILENCE_MS])
    test(`CLEAN: contradicted after ${silenceMs}ms is withheld`, async t => {
      assert.deepEqual(await settledOver(t, CONTRADICTED, silenceMs), TEXT_REFUSED)
    })
})
