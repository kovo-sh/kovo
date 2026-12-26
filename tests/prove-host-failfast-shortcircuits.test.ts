/**
 * C96 M3 (Rung-1, < 5s, `$0`, loopback): fail-fast Round-1 short-circuits of the prove host. Each applies only to a
 * round that is already doomed to reject; a confirmation still needs both rounds confirmed by the untouched kernel.
 *
 * - SC-1 lazy hop-1 quiesce lease: a quiet-window (`tenancy_canary`) round whose script crashes before any traffic
 *   acquires 0 `OriginQuiesceBarrier` leases, so it neither queues behind nor blocks a sibling worker's hold.
 * - SC-4 dry quiesce check: only a race-rejected tenancy evaluation the pure kernel would confirm on a clean window
 *   earns the real-HTTP replay; its kernel results are never a verdict (the end-to-end vuln / clean twin pins over the
 *   real kernel live in `prove-origin-quiesce-quiet-window.test.ts`).
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  OriginQuiesceBarrierRegistry,
  type OriginQuiesceBarrier,
} from '../src/server/boundary/transport/origin-quiesce-barrier.ts'
import { createKernel, witnessAuthzVerdict, type BoundKernel } from '../src/server/kernel/index.ts'
import { originQuiesceReject } from '../src/server/kernel/support/tenancy-window-soundness.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import {
  dryQuiesceEligibilityOf,
  noteQuietWindowRace,
  QUIET_WINDOW_RACE_REJECT,
  type QuietWindowRace,
  takeQuietWindowRace,
} from '../src/server/verify/coding-prove/prove-quiet-window.ts'
import {
  tappedSettlementKernel,
  openSettlementTap,
  tapSettlement,
  type TappedTenancyEvaluation,
} from '../src/server/verify/coding-prove/prove-settlement-tenancy-tap.ts'
import {
  barrierQuiescePort,
  enterBarrierLikeTransport,
  proveHostTestPorts,
} from './helpers/prove-host-test-ports.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const ORIGIN = 'http://127.0.0.1:9'
const WORKER = 'test:failfast'

function hostOver(barrier: OriginQuiesceBarrier) {
  const counters = new Map<string, number>()
  const sent: string[] = []
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'c96-failfast',
    targetOrigin: ORIGIN,
    personas: [],
    originQuiesce: barrierQuiescePort(barrier, WORKER),
    onCounter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
    send: async (_persona, req, signal) => {
      const leave = await enterBarrierLikeTransport(barrier, req, signal, WORKER)
      sent.push(`${req.method} ${new URL(req.url).pathname}`)
      leave()
      return { status: 200, headers: {}, body: '{}' }
    },
  })
  return { host, counters, sent }
}

describe('SC-1 lazy hop-1 quiesce lease', () => {
  it('a line-2 crash acquires 0 leases and never waits on a sibling exclusive hold', async () => {
    const barrier = new OriginQuiesceBarrierRegistry(liveHostRuntime, { waitMaxMs: 5_000 }).forRun(
      'sc1-crash',
    )
    const sibling = await barrier.acquireExclusiveLease({
      ...{ origin: ORIGIN, workerId: 'sibling', signal: null },
    })
    const { host, counters, sent } = hostOver(barrier)
    const started = Date.now()
    const out = await host.runProofScript({
      oracle: 'tenancy_canary',
      timeoutMs: 2_000,
      script: `const marker = 1\nthrow new Error('line 2 crash ' + marker)`,
    })
    checkPerfBudget({
      file: import.meta.filename,
      name: 'crashed-round-no-queue',
      ms: Date.now() - started,
      budgetMs: 1_000,
    })
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'script_error', JSON.stringify(out))
    assert.deepEqual(sent, [], 'nothing reached the wire')
    assert.equal(counters.get('coding_prove.quiesce.lease_requested'), undefined)
    assert.equal(counters.get('coding_prove.quiesce.lease_at_round_open'), undefined)
    assert.equal(counters.get('coding_prove.round1.short_circuit.lazy_quiesce_unacquired'), 1)
    assert.equal(barrier.snapshotLease(sibling).holdsExclusive, true, 'the sibling hold is intact')
    barrier.releaseLease(sibling)
    barrier.dispose()
  })

  it('the first target hop takes the quiet-window lease before reaching the wire (one lease per round)', async () => {
    const barrier = new OriginQuiesceBarrierRegistry(liveHostRuntime).forRun('sc1-hop')
    const { host, counters, sent } = hostOver(barrier)
    const out = await host.runProofScript({
      oracle: 'tenancy_canary',
      timeoutMs: 2_000,
      script: `
        await kovo.http('anonymous', { method: 'POST', url: '/api/items', json: {} })
        await kovo.http('anonymous', { method: 'POST', url: '/api/items', json: {} })
        throw new Error('crash after the target hops')
      `,
    })
    assert.equal(out.reasonCode, 'script_error', JSON.stringify(out))
    assert.deepEqual(sent, ['POST /api/items', 'POST /api/items'])
    assert.equal(counters.get('coding_prove.quiesce.lease_at_round_open'), 1)
    assert.equal(counters.get('coding_prove.quiesce.lease_requested'), 1)
    assert.equal(counters.get('coding_prove.quiesce.lease_released'), 1)
    assert.equal(
      counters.get('coding_prove.round1.short_circuit.lazy_quiesce_unacquired'),
      undefined,
    )
    barrier.dispose()
  })
})

// ---------------------------------------------------------------------------------------------------------------------
// SC-4: the dry check over a recording kernel whose tenancy verdict is the window-soundness leaf (`originQuiesceReject`)
// AND a fixed post-window outcome (`wouldConfirm`): it models "a quiet wire would / would not flip this round".

type TenancyInput = Parameters<BoundKernel['evaluateTenancyCanary']>[0]
type TenancyVerdict = ReturnType<BoundKernel['evaluateTenancyCanary']>

const real = createKernel()
const BASE_VERDICT: TenancyVerdict = real.evaluateTenancyCanary({ mode: 'read' } as TenancyInput)

function windowKernel(wouldConfirm: boolean) {
  const judged: TenancyInput[] = []
  const kernel: BoundKernel = {
    ...real,
    evaluateTenancyCanary: input => {
      judged.push(input)
      const raced = originQuiesceReject(input.originQuiesceProof, input.mode)
      const rejectedBy = raced ?? (wouldConfirm ? null : 'no_cross_tenant_leak')
      return witnessAuthzVerdict(
        { ...BASE_VERDICT, confirmed: rejectedBy === null, rejectedBy },
        'test.windowKernel',
      )
    },
  }
  return { kernel, judged }
}

const racedInput = (foreignMutationsInWindow: number): TenancyInput =>
  ({
    mode: 'read',
    originQuiesceProof: {
      kind: 'broker_origin_quiesced',
      epochStart: 4,
      epochEnd: 4 + foreignMutationsInWindow,
      ownMutatingExchanges: 0,
      foreignMutationsInWindow,
      uncertainEpoch: false,
    },
  }) as TenancyInput

/** One tapped settlement phase over `kernel` evaluating `input`: the evaluations the dry check reads. */
function settleTapped(kernel: BoundKernel, input: TenancyInput): TappedTenancyEvaluation[] {
  const sink = openSettlementTap()
  tapSettlement(sink, () => tappedSettlementKernel(kernel).evaluateTenancyCanary(input))
  return sink.tenancy
}

describe('SC-4 dry quiesce eligibility (pure kernel, boolean gate only)', () => {
  it('the settlement tap delegates verbatim and records only inside a tapped phase', () => {
    const { kernel } = windowKernel(true)
    const tapped = tappedSettlementKernel(kernel)
    const sink = openSettlementTap()
    const verdict = tapSettlement(sink, () => tapped.evaluateTenancyCanary(racedInput(1)))
    assert.equal(verdict.rejectedBy, QUIET_WINDOW_RACE_REJECT)
    assert.equal(sink.tenancy.length, 1)
    assert.equal(sink.tenancy[0]!.verdict, verdict, 'the settlement reads the kernel verdict as-is')
    tapped.evaluateTenancyCanary(racedInput(1))
    assert.equal(sink.tenancy.length, 1, 'outside a tapped settlement phase nothing is recorded')
  })

  it('replays when a quiet wire would flip the race reject to confirmed (eligible)', () => {
    const { kernel, judged } = windowKernel(true)
    const evaluations = settleTapped(kernel, racedInput(2))
    assert.equal(dryQuiesceEligibilityOf(kernel, { tenancy: evaluations, causal: [] }, 'kernel_input'), 'eligible')
    const quiet = judged.at(-1)!.originQuiesceProof
    assert.deepEqual(quiet, {
      ...racedInput(2).originQuiesceProof,
      foreignMutationsInWindow: 0,
      epochEnd: 4,
    })
  })

  it('skips the replay when the round would still reject on a quiet wire (ineligible)', () => {
    const { kernel } = windowKernel(false)
    const evaluations = settleTapped(kernel, racedInput(1))
    assert.equal(
      dryQuiesceEligibilityOf(kernel, { tenancy: evaluations, causal: [] }, 'kernel_input'),
      'ineligible',
    )
  })

  it('a race settled with no tenancy kernel input stays unprobed (the replay runs as before)', () => {
    const { kernel } = windowKernel(false)
    const evaluations = settleTapped(kernel, racedInput(0))
    assert.equal(
      dryQuiesceEligibilityOf(kernel, { tenancy: evaluations, causal: [] }, 'kernel_input'),
      'unprobed',
      'non-race rejects never probe',
    )
    assert.equal(dryQuiesceEligibilityOf(kernel, { tenancy: [], causal: [] }, 'kernel_input'), 'unprobed')
  })

  it('a host-window race beside a re-judged tenancy reject still replays (never ineligible)', () => {
    const evaluations = settleTapped(windowKernel(false).kernel, racedInput(1))
    const core = { quietWindowRaces: new Map() } as unknown as ProveHostCore
    const raceOf = (...sources: readonly QuietWindowRace[]) => {
      for (const source of sources)
        noteQuietWindowRace(core, 'round', QUIET_WINDOW_RACE_REJECT, source)
      const race = takeQuietWindowRace(core, 'round')
      assert.ok(race !== null)
      const tap = { tenancy: evaluations, causal: [] }
      return dryQuiesceEligibilityOf(windowKernel(false).kernel, tap, race)
    }
    assert.equal(raceOf('kernel_input', 'host_window'), 'unprobed')
    assert.equal(raceOf('host_window', 'kernel_input'), 'unprobed')
    assert.equal(raceOf('kernel_input'), 'ineligible', 'the mark never outlives its round')
  })

  it('a reject that is no race leaves no mark', () => {
    const core = { quietWindowRaces: new Map() } as unknown as ProveHostCore
    noteQuietWindowRace(core, 'round', 'uncertain_epoch', 'host_window')
    noteQuietWindowRace(core, 'round', null, 'kernel_input')
    assert.equal(takeQuietWindowRace(core, 'round'), null)
  })
})
