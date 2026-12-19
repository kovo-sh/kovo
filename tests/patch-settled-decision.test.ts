/**
 * Settled Gate-6 outcome drives repair eligibility: the repair loop re-prompts the author only on a settled `rejected`
 * outcome (no reason-code wordlist). Pins (1) 48-case parity: over the whole pure decision input space, `rejected` is
 * exactly the patch-attributable decisions the retired reason-code set listed; (2) rollback / error precedence: a
 * rollback desync or an undecided / errored trial always settles `withheld`, never the pre-rollback decision.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  evaluateGate6BaselineDecision,
  settleGate6TrialOutcome,
  type Gate6BaselineDecisionInput,
  type Gate6BaselineOutcome,
  type Gate6RetestVerdict,
} from '../src/server/remediation/patch-workflow-gate6-baseline.ts'

const VERDICTS: readonly Gate6RetestVerdict[] = ['reproduced', 'fixed', 'inconclusive']
const BOOLS = [false, true] as const

function allInputs(): Gate6BaselineDecisionInput[] {
  const out: Gate6BaselineDecisionInput[] = []
  for (const retestVerdict of VERDICTS)
    for (const baselineObserved of BOOLS)
      for (const baselineHealthyBefore of BOOLS)
        for (const baselineHealthy of BOOLS)
          for (const baselineAfterProbeError of BOOLS)
            out.push({
              retestVerdict,
              baselineObserved,
              baselineHealthyBefore,
              baselineHealthy,
              baselineAfterProbeError,
            })
  return out
}

test('48-case parity: settled rejected === the patch-attributable decisions (still reproduced / baseline regressed)', () => {
  const inputs = allInputs()
  assert.equal(inputs.length, 48)
  const legacyRepairable = new Set(['still_reproduced', 'baseline_regressed'])
  let rejected = 0
  for (const input of inputs) {
    const decision = evaluateGate6BaselineDecision(input)
    const settled = settleGate6TrialOutcome(decision.outcome, false)
    assert.equal(settled, decision.outcome, JSON.stringify(input))
    assert.equal(
      settled === 'rejected',
      legacyRepairable.has(decision.reasonCode),
      JSON.stringify({ input, decision }),
    )
    if (settled === 'rejected') rejected += 1
  }
  assert.ok(rejected > 0 && rejected < inputs.length, 'both repairable and final outcomes occur')
})

test('rollback desync withholds every decision; an undecided or errored trial settles withheld', () => {
  const outcomes: readonly Gate6BaselineOutcome[] = ['fixed', 'withheld', 'rejected']
  for (const decided of outcomes)
    assert.equal(settleGate6TrialOutcome(decided, true), 'withheld', decided)
  for (const input of allInputs()) {
    const { outcome } = evaluateGate6BaselineDecision(input)
    assert.equal(settleGate6TrialOutcome(outcome, true), 'withheld', JSON.stringify(input))
  }
  assert.equal(settleGate6TrialOutcome(null, false), 'withheld')
  assert.equal(settleGate6TrialOutcome(null, true), 'withheld')
})
