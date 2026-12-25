/**
 * PGT-E5: the shared causal-miss relay and the `mixed_op_race` causal veto. A kernel miss is relayed verbatim (its
 * reject code, UNSAT locus and next move); a round the race producer cannot arm keeps the legacy verdict (`null`).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { createKernel } from '../src/server/kernel/index.ts'
import {
  causalMissRejection,
  type CausalProofMiss,
} from '../src/server/verify/coding-prove/causal/producer-kit.ts'
import { mixedOpRaceCausalVeto } from '../src/server/verify/coding-prove/prove-causal-race-producer.ts'
import { singleWinnerRound } from '../src/server/verify/coding-prove/prove-protocol-race-settlement.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'

describe('causal veto relay', () => {
  it('relays a kernel causal miss as a rejection carrying its code and next move', () => {
    // The adapter-miss shape `kernel.evaluateCausalProof` returns for a family gate miss.
    const result = {
      family: 'mixed_op_race',
      ok: false,
      confirmed: false,
      rejectCode: 'causal_effect_unwitnessed',
      unsat: {
        ok: false,
        kind: 'adapter',
        family: 'mixed_op_race',
        reason: 'race_effect_unwitnessed',
        nextMove: 'rewitness_effect',
      },
    } as unknown as CausalProofMiss
    const out = causalMissRejection('/wallet/:id', result, 'protocol_state')
    assert.equal(out.confirmed, false)
    assert.ok(!out.confirmed)
    assert.equal(out.reasonCode, result.rejectCode)
    assert.equal(out.failedStage, 'protocol_state')
    assert.equal(out.pathTemplate, '/wallet/:id')
    assert.ok(
      out.hint?.startsWith('causal causal_effect_unwitnessed (adapter:race_effect_unwitnessed)'),
    )
    assert.ok(out.hint?.endsWith('next move: rewitness_effect'))
  })

  it('a round without race choreography never vetoes (legacy verdict kept) and never evaluates', () => {
    const counters: string[] = []
    const taps: unknown[] = []
    const core = {
      runId: 'run-veto',
      personaMap: new Map(),
      evidence: { kind: 'unbound' },
      kernel: createKernel(),
      kernelSnapshots: { kind: 'bound', onCausalProofEvaluated: (r: unknown) => taps.push(r) },
      onCounter: (name: string) => counters.push(name),
    } as unknown as ProveHostCore
    const state = {
      round: 1,
      exchanges: [],
      canaries: [],
      bindings: {
        cliArgs: { invariant: 'mutually_exclusive_ops' },
        params: new Map(),
        adopted: [],
      },
      ...newRoundExecLedgers(),
    } as unknown as RoundState
    assert.equal(mixedOpRaceCausalVeto(core, state, '/wallet'), null)
    assert.deepEqual(taps, [])
  })

  it('only a declared single-winner invariant is eligible for the veto', () => {
    const eligible = (cliArgs: Readonly<Record<string, unknown>>) =>
      singleWinnerRound({
        bindings: { cliArgs, params: new Map(), adopted: [] },
        ...newRoundExecLedgers(),
      } as unknown as RoundState)
    assert.equal(eligible({ invariant: 'mutually_exclusive_ops' }), true)
    assert.equal(eligible({ invariant: 'count_exceeds_serial', allowedLimit: 1 }), true)
    assert.equal(eligible({ invariant: 'count_exceeds_serial', allowedLimit: 2 }), false)
    assert.equal(eligible({ invariant: 'count_exceeds_serial' }), false)
    assert.equal(eligible({}), false)
  })
})
