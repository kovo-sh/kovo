/**
 * Run stop gate, two false-negative classes (< 5s, $0, virtual clock):
 *   - persona preflight: all-401 floor sends alone never refuse a run; only custody `degraded` for every persona does;
 *   - deadline grace: an explore round in flight (its auto-matrix may still confirm) defers the abort exactly like a
 *     proof round, at most `runSettleGraceMs`; an idle deadline aborts at once.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { runSettleGraceMs } from '../src/server/core/budgets/run-safety-budgets-deadline.ts'
import { NO_AUTO_SETTLE } from '../src/server/core/ports/explore-auto-settle.ts'
import type { KovoScanRuntime } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  personaAuthPreflight,
  personaAuthPreflightError,
  RunStopGate,
} from '../src/server/engine/coding-swarm/run-stop-gate.ts'
import { virtualHostRuntime } from './helpers/virtual-host-runtime.ts'

const T0 = 1_700_000_000_000
const RUN_MS = 81_000
const GRACE_MS = runSettleGraceMs(RUN_MS)

type Kernel = KovoScanRuntime['kernel']
type ExploreOutcome = Awaited<ReturnType<Kernel['runExploreScript']>>
type ProofOutcome = Awaited<ReturnType<Kernel['runProofScript']>>

const EXPLORE: Parameters<Kernel['runExploreScript']>[0] = {
  script: 's',
  autoMatrix: { kind: 'off', reason: 'agent_explore_round' },
}
const EXPLORED: ExploreOutcome = {
  ok: true,
  exitCode: 0,
  consoleLines: [],
  notes: [],
  exchanges: [],
  browserExchanges: 0,
  autoSettle: NO_AUTO_SETTLE,
}
const REJECTED: ProofOutcome = {
  confirmed: false,
  oracle: 'cross_tenant_read',
  round: 1,
  receipt: {},
}

/** A gate on a virtual clock whose explore and proof rounds settle when the test releases them. */
function harness() {
  const clock = virtualHostRuntime(T0)
  const counters = new Map<string, number>()
  const explore = Promise.withResolvers<ExploreOutcome>()
  const proof = Promise.withResolvers<ProofOutcome>()
  const rt = {
    hostRuntime: clock,
    telemetry: {
      recordCounter: (n: string, d = 1) => void counters.set(n, (counters.get(n) ?? 0) + d),
      spendUsd: () => 0,
      elapsedSec: () => 0,
    },
    kernel: { runExploreScript: () => explore.promise, runProofScript: () => proof.promise },
  } as unknown as KovoScanRuntime
  const gate = new RunStopGate(rt, {
    target: 'http://127.0.0.1:9',
    budgetUsd: 1,
    deadlineMs: T0 + RUN_MS,
  })
  const settle = (n: string) => counters.get(`coding_swarm.deadline_settle.${n}`)
  return { clock, gate, kernel: gate.observe(rt).kernel, explore, proof, settle }
}

describe('persona preflight: floor 401s are a fact, custody is the verdict', () => {
  const authenticated = ['alice', 'bob']
  const seeded = authenticated.map(persona => ({ persona, sends: 3, status401: 3 }))

  it('all-401 sends stay healthy while custody is silent or healed', () => {
    const healed = new Map([
      ['alice', 'healed'],
      ['bob', 'healed'],
    ] as const)
    for (const health of [new Map<string, never>(), healed]) {
      const p = personaAuthPreflight({ authenticated, health, seeded })
      assert.deepEqual(p, { kind: 'healthy' })
      assert.equal(personaAuthPreflightError(p), null)
    }
  })

  it('every persona degraded in custody still fails at $0, with or without send tallies', () => {
    const health = new Map([
      ['alice', 'degraded'],
      ['bob', 'degraded'],
    ] as const)
    for (const input of [
      { authenticated, health, seeded },
      { authenticated, health },
    ]) {
      const p = personaAuthPreflight(input)
      assert.deepEqual(p, { kind: 'custody_degraded', personas: authenticated })
      assert.match(personaAuthPreflightError(p)?.message ?? '', /custody_degraded=alice,bob/)
    }
  })
})

describe('deadline grace counts explore rounds', () => {
  it('an explore in flight at the deadline settles inside the grace, then the run aborts', async () => {
    const h = harness()
    const round = h.kernel.runExploreScript(EXPLORE)
    await h.clock.advance(RUN_MS)
    assert.equal(h.gate.first, 'deadline')
    assert.equal(h.gate.open(), false)
    assert.equal(h.gate.signal.aborted, false)
    assert.equal(h.settle('deferred'), 1)
    await assert.rejects(h.kernel.runExploreScript(EXPLORE), /no new round may start/)
    h.explore.resolve(EXPLORED)
    assert.equal(await round, EXPLORED)
    assert.equal(h.gate.signal.aborted, false, 'the caller books the outcome before the abort')
    await h.clock.advance(0)
    assert.equal(h.gate.signal.aborted, true)
    assert.equal(h.settle('proofs_settled'), 1)
    assert.equal(h.clock.pendingTimers(), 0)
  })

  it('a hung explore is aborted exactly when the grace ends', async () => {
    const h = harness()
    void h.kernel.runExploreScript(EXPLORE)
    await h.clock.advance(RUN_MS + GRACE_MS - 1)
    assert.equal(h.gate.signal.aborted, false)
    await h.clock.advance(1)
    assert.equal(h.gate.signal.aborted, true)
    assert.equal(h.settle('grace_expired'), 1)
  })

  it('a failed explore releases its count; the abort waits for the proof beside it', async () => {
    const h = harness()
    const explore = h.kernel.runExploreScript(EXPLORE)
    const proof = h.kernel.runProofScript({ oracle: 'cross_tenant_read', script: 's' })
    await h.clock.advance(RUN_MS)
    assert.equal(h.settle('deferred'), 2)
    h.explore.reject(new Error('sandbox died'))
    await assert.rejects(explore, /sandbox died/)
    await h.clock.advance(0)
    assert.equal(h.gate.signal.aborted, false)
    h.proof.resolve(REJECTED)
    await proof
    await h.clock.advance(0)
    assert.equal(h.gate.signal.aborted, true)
  })

  it('an idle deadline aborts immediately, also after an explore that settled earlier', async () => {
    const h = harness()
    h.explore.resolve(EXPLORED)
    await h.kernel.runExploreScript(EXPLORE)
    await h.clock.advance(RUN_MS)
    assert.equal(h.gate.signal.aborted, true)
    assert.equal(h.settle('deferred'), undefined)
    assert.equal(h.clock.pendingTimers(), 0)
  })
})
