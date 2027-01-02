/**
 * Rung-1 (<5s, `$0`, loopback model or simulated time): a lone review profile that refuses requests for a few seconds
 * (503, 429) costs the pass its backoff, never the review. Only stalls and broken streams spend the bounded re-sends
 * (`p64-5-tier2-fact-check-timeouts.test.ts` pins the stall bound itself).
 */
import { checkLive, DISCLAIMED, DISCLAIMS } from './helpers/disclaimer-review.ts'
import assert from 'node:assert/strict'
import { rmSync } from 'node:fs'
import { after, describe, test, type TestContext } from 'node:test'
import type { FaultPlan } from '../scripts/lib/synth-llm/types.ts'
import { liveHostRuntime, type HostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { createStallCreditedRunTimeHorizon } from '../src/server/engine/coding-swarm/seam-contracts.ts'
import { createV9TurnDriver } from '../src/server/engine/live-turn-driver.ts'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import { defaultMaxTransportRetries } from '../src/server/runtime/llm/provider-core-options.ts'
import { ProviderFailureError } from '../src/server/runtime/llm/provider.ts'
import { SPAN_CLAIM_TOOL_NAME } from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import { ACQUITS, closeScan, stripped } from './helpers/close-scan.ts'
import { close, liveBinder, modelServer, SHELL } from './helpers/post-loop-close.ts'
import { storeScratchDir } from './helpers/store-scratch-root.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { withEnv } from './helpers/with-env.ts'
import { createSimProvider, createSimTapes } from './sim/sim-provider.ts'
import { createSimRuntime } from './sim/sim-runtime.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const env = withEnv({
  KOVO_OFFLINE: undefined,
  KOVO_NETWORK_FIXTURE: undefined,
  KOVO_PROVIDER_NO_TOKEN_MS: undefined,
})
after(() => env[Symbol.dispose]())

/** More refusals in a row than the bounded re-sends would outlast. */
const REFUSALS = defaultMaxTransportRetries + 3

describe('the live reviewer over a lone profile with a short outage', () => {
  assert.ok(ACQUITS.kind === 'submitted')
  const args = ACQUITS.args as Record<string, unknown>
  const REPLIES = [
    { text: '', calls: [SHELL] },
    { text: '', calls: [{ name: 'submit_verdict', arguments: args }] },
  ]
  /** The backoff between re-sends, at a hundredth of its length. */
  const runtime: HostRuntime = {
    ...liveHostRuntime,
    sleep: (ms, signal) => liveHostRuntime.sleep(ms / 100, signal),
  }

  test('503s in the middle of the conversation: the lead is still reviewed', async t => {
    const { bodies, profile } = await modelServer(t, REPLIES, request =>
      request >= 1 && request < 1 + REFUSALS ? 503 : null,
    )
    const s = await closeScan(t)
    s.seal(stripped())
    const opened = s.open()
    const session = Object.create(opened, {
      graph: { value: Object.create(opened.graph, { runtime: { value: runtime } }) },
    }) as typeof opened
    await close(s, liveBinder(profile), { session })
    const end = s.storage
      .eventsAfter(s.runId, 0)
      .find(e => e.kind === TIER2_JUDGED_EVENT.settled || e.kind === TIER2_JUDGED_EVENT.failed)
    assert.deepEqual(end?.detail['outcomes'], { 'abstain.label_intentionally_open': 1 })
    assert.equal(bodies.length, REPLIES.length + REFUSALS)
  })

  test('429s without Retry-After at the span-claim check: the claim is still checked', async t => {
    const report = { text: '', calls: [{ name: SPAN_CLAIM_TOOL_NAME, arguments: DISCLAIMS }] }
    const { bodies, profile } = await modelServer(t, [report], request =>
      request < REFUSALS ? 429 : null,
    )
    const s = await closeScan(t)
    assert.deepEqual(await checkLive(s, profile, { runtime }), DISCLAIMED)
    assert.equal(bodies.length, 1 + REFUSALS)
  })
})

describe('what spends the bounded re-sends of a lone profile', () => {
  const NEVER = new AbortController().signal
  const HOUR_MS = 3_600_000
  const DOWN: FaultPlan = { http: { kind: 'http_5xx', status: 503 } }
  const STALL: FaultPlan = { http: { kind: 'ttfb_stall', ms: HOUR_MS } }
  const RESET: FaultPlan = { sse: { kind: 'tcp_reset' } }

  async function turnOver(
    t: TestContext,
    fault: (n: number) => FaultPlan | undefined,
    wallMs = HOUR_MS,
    maxTransportRetries = defaultMaxTransportRetries,
  ) {
    const dir = storeScratchDir('kovo-p1-17-')
    const storage = openPrimedStore(dir)
    const { runId } = await setupApprovedRun(storage)
    t.after(() => {
      disposeRunScope(runId)
      storage.close()
      rmSync(dir, { recursive: true, force: true })
    })
    const runtime = createSimRuntime(1)
    const provider = createSimProvider({
      ...{ seed: 1, latency: createSimTapes(1).latency, runtime },
      profiles: [{ id: 'only', fault }],
      brain: () => ({ kind: 'text', label: 'served', text: 'the turn was served' }),
    })
    const metrics = { costUsd: 0, tokens: 0, terminationReason: 'completed' as const }
    const driver = createV9TurnDriver({
      ...{ runtime, storage, providerSeams: provider.seams, signal: NEVER, metrics },
      ...{ run: storage.run(runId), pool: provider.profiles, secrets: [] },
      horizon: createStallCreditedRunTimeHorizon({
        ...{ baseDeadlineMs: runtime.wallNow() + wallMs, maxDurationMs: wallMs },
        ...{
          signal: NEVER,
          runtime,
          hardStop: { hardStopMs: runtime.wallNow() + wallMs, wrapReserveMs: 0 },
        },
      }),
      ...{ checkRunLimit: () => null, assertRunLimit: () => undefined },
      maxTransportRetries,
    })
    const turn = runtime.run(() =>
      driver({
        asset: { assetId: 'asset' } as never,
        ...{ branchId: 'lead', turn: 1, toolNames: ['bash'] },
        messages: [
          { role: 'system', content: 'Verify the operation.' },
          { role: 'user', content: 'Case.' },
        ],
      }),
    )
    return { turn, metrics, requests: provider.requests }
  }

  for (const [name, fault, kind] of [
    ['stalls', STALL, 'stall'],
    ['broken streams', RESET, 'stream_drop'],
  ] as const)
    test(`${name} stay bounded, also after an outage`, async t => {
      const r = await turnOver(t, n => (n <= REFUSALS ? DOWN : fault))
      await assert.rejects(
        r.turn,
        (err: unknown) => err instanceof ProviderFailureError && err.kind === kind,
      )
      assert.equal(r.requests.length, REFUSALS + defaultMaxTransportRetries + 1)
    })

  test('a caller that allows no re-sends gets none, also for a refusal', async t => {
    const r = await turnOver(t, () => DOWN, HOUR_MS, 0)
    await assert.rejects(
      r.turn,
      (err: unknown) => err instanceof ProviderFailureError && err.kind === 'server',
    )
    assert.equal(r.requests.length, 1)
  })

  test('an outage that never ends stops at the wall', async t => {
    const r = await turnOver(t, () => DOWN, 60_000)
    assert.deepEqual([...(await r.turn)], [])
    assert.equal(r.metrics.terminationReason, 'timed_out')
  })
})
