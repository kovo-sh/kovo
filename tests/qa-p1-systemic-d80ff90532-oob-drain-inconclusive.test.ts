/**
 * QA P1 `systemic-d80ff90532`: a round-close OOB drain whose registered window closes before the control watch the
 * kernel's latency coverage needs (`oob_control_window_too_short` with a host drain shortfall) settles as the host code
 * `oob_drain_window_shortfall` (`inconclusive`, retryable, never poisons the lead). A kernel `oob_control_window_too_short`
 * with no drain shortfall, and the genuine refutations (clean twin silent, benign control fired), stay refuted (0 FP).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  drainOobRound,
  oobRejectCodeOf,
} from '../src/server/verify/coding-prove/oob/custody-session.ts'
import { OOB_DIRECT_TARGET } from '../src/server/verify/coding-prove/oob/custody-snapshot.ts'
import type {
  ProveOobCallback,
  ProveOobCustodyPort,
  ProveOobMint,
} from '../src/server/verify/coding-prove/prove-host-ports.ts'
import {
  openOobDrainWindow,
  PROVE_OOB_DRAIN_WINDOW,
} from '../src/server/verify/coding-prove/oob/custody-session.ts'
import {
  classifyKernelRejectCode,
  isClassifiedRejectCode,
  isKernelRefutation,
} from '../src/server/verify/leads/reject-lattice.ts'

type BoundPort = Extract<ProveOobCustodyPort, { kind: 'bound' }>

const port = {
  kind: 'bound',
  internalSentinel: () => ({ kind: 'unavailable', reason: 'not_bound' }),
  mintOobCallback: () => assert.fail('no mint in a drain test'),
  drainOobEvents: async (): Promise<ProveOobCallback[]> => [],
  snapshot: () => assert.fail('the drain never takes the snapshot itself'),
  targetScope: OOB_DIRECT_TARGET,
} as unknown as BoundPort

const arms: readonly ProveOobMint[] = [
  { token: 'tok-p', carrier: 'live', value: 'https://broker.example/c/tok-p' },
  { token: 'tok-c', carrier: 'live', value: 'https://broker.example/c/tok-c' },
]

async function drainWithPending(pending: (settles: number) => number | null) {
  using _narrowed = PROVE_OOB_DRAIN_WINDOW.narrowForTests(400)
  let settles = 0
  const out = await drainOobRound({
    ...{ port, armMints: arms },
    probeOrigin: 'https://app-a.example',
    drain: openOobDrainWindow(AbortSignal.timeout(5_000)),
    capture: () => ({ kind: 'captured', watch: { callbacks: [] } }),
    settle: { run: () => ++settles, pendingMs: s => pending(s) },
  })
  assert.equal(out.kind, 'drained')
  return { out: out as Extract<typeof out, { kind: 'drained' }>, settles }
}

describe('OOB drain-window shortfall settles inconclusive, never refuted', () => {
  it('a control watch longer than the drain window surfaces the shortfall from drainOobRound', async () => {
    const { out, settles } = await drainWithPending(() => 60_000)
    assert.equal(
      out.controlWatchShortfallMs,
      60_000,
      'the drain never waits past its registered window',
    )
    assert.equal(settles, 1)
  })

  it('an in-window control watch is waited out and leaves no shortfall', async () => {
    const { out, settles } = await drainWithPending(s => (s === 1 ? 20 : null))
    assert.equal(out.controlWatchShortfallMs, null)
    assert.equal(settles, 2)
  })

  it('the kernel window-too-short reason under a host shortfall is retryable inconclusive', () => {
    const code = oobRejectCodeOf('oob_control_window_too_short', 0, 60_000)
    assert.equal(code, 'oob_drain_window_shortfall')
    assert.equal(isClassifiedRejectCode(code), true)
    assert.equal(classifyKernelRejectCode(code), 'inconclusive')
    assert.equal(isKernelRefutation(code), false, 'a host drain cutoff never poisons the lead')
  })

  it('genuine rejections with the full control watch elapsed stay refuted (0 FP)', () => {
    for (const [kernelCode, callbacks] of [
      ['oob_control_window_too_short', 0],
      ['oob_no_connection_hit', 0],
      ['oob_benign_control_fired', 2],
    ] as const) {
      const code = oobRejectCodeOf(kernelCode, callbacks, null)
      assert.equal(code, kernelCode)
      assert.equal(isKernelRefutation(code), true, kernelCode)
    }
  })

  it('a shortfall never rewrites any other kernel reason', () => {
    assert.equal(oobRejectCodeOf('oob_benign_control_fired', 2, 60_000), 'oob_benign_control_fired')
    assert.equal(oobRejectCodeOf('oob_no_connection_hit', 1, 60_000), 'oob_callback_unattributed')
  })
})
