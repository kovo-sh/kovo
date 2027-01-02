/**
 * A round gives its hold on the app back, or reads how long it still has it. When the run has ended the hold went with it:
 * that is counted, and the round ends as usual. Any other failure there is a bug of Kovo and is thrown, never counted as a
 * run that ended. Real barrier and round ledgers.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { OriginQuiesceBarrierRegistry } from '../src/server/boundary/transport/origin-quiesce-barrier.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { CANONICAL_DIAL } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import type { ProveOriginQuiescePort } from '../src/server/verify/coding-prove/prove-host-port-seams.ts'
import { ProveRoundClock } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import {
  releaseRoundQuiesce,
  roundQuiesceHoldOf,
  roundSettlementHoldsOf,
} from '../src/server/verify/coding-prove/prove-round-origin-lease.ts'
import { barrierQuiescePort, testProveHostCore } from './helpers/prove-host-test-ports.ts'
import { valueOf } from './helpers/result-arms.ts'

const ORIGIN = 'http://127.0.0.1:4100'
const SESSION = 'round-1'

type BoundPort = Extract<ProveOriginQuiescePort, { readonly kind: 'bound' }>

/** One round that holds the app; `broken`: what the port does instead. */
async function holdingRound(broken: Partial<BoundPort> = {}) {
  const barrier = new OriginQuiesceBarrierRegistry(liveHostRuntime).forRun('run-release')
  const counters: string[] = []
  const core = testProveHostCore({
    targetOrigin: ORIGIN,
    originQuiesce: { ...(barrierQuiescePort(barrier, 'w0') as BoundPort), ...broken },
    onCounter: name => void counters.push(name),
  })
  const round = {
    ...{ session: SESSION, clock: new ProveRoundClock(liveHostRuntime) },
    caller: { kind: 'run_session' as const },
  }
  const signal = AbortSignal.timeout(5_000)
  assert.ok(
    valueOf(
      await roundQuiesceHoldOf(core, round, ORIGIN, signal, 'exclusive_prove', CANONICAL_DIAL),
    ),
  )
  return { barrier, core, counters }
}

const broken = () => {
  throw new TypeError('a bug of ours')
}

test('a run that ended took the hold along: counted, and the round ends', async () => {
  const { barrier, core, counters } = await holdingRound()
  barrier.dispose()
  assert.deepEqual(roundSettlementHoldsOf(core, SESSION), [
    { kind: 'unreadable', code: 'barrier_disposed' },
  ])
  releaseRoundQuiesce(core, SESSION)
  assert.ok(counters.includes('coding_prove.quiesce.release_failed.barrier_disposed'))
  assert.ok(!counters.includes('coding_prove.quiesce.lease_released'))
})

test('a bug while the hold is given back is thrown', async t => {
  const { barrier, core, counters } = await holdingRound({ release: broken })
  t.after(() => barrier.dispose())
  assert.throws(() => releaseRoundQuiesce(core, SESSION), TypeError)
  assert.ok(!counters.some(name => name.includes('release_failed')))
})

test('a bug while the hold is read is thrown', async t => {
  const { barrier, core } = await holdingRound({ holdDeadline: broken })
  t.after(() => barrier.dispose())
  assert.throws(() => roundSettlementHoldsOf(core, SESSION), TypeError)
})
