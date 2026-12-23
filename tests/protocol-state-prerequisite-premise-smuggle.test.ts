/**
 * Independent kernel review pin (@kernel) for `prerequisite_omission` effect attribution: a cross-actor gate or a
 * conserved-cost boundary that also carries host-verified restricted-field premise fields (writer authority + a schema
 * read-only premise naming the write-side flag) still rejects `effect_unattributed`, because only the boundary KIND
 * selects the restricted arm; relabelling the canary-witness input as `restricted_transition_premise` rejects
 * `restricted_premise_missing`. Replays `tests/parity/corpus/r305-prereq-boundary-premise-smuggle-fp.json` through the
 * real `protocol_state` dispatcher.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'

import {
  evaluateProtocolStateOracle,
  type ProtocolStateOracleRequest,
} from '../src/server/kernel/oracles/protocol-state.ts'

type Input = Extract<ProtocolStateOracleRequest, { oracle: 'prerequisite_omission' }>['input']
interface Counterexample {
  readonly id: string
  readonly input: Input
  readonly expected: { readonly confirmed: false; readonly rejectedBy: string }
}
const corpus = JSON.parse(
  readFileSync(
    new URL('./parity/corpus/r305-prereq-boundary-premise-smuggle-fp.json', import.meta.url),
    'utf8',
  ),
) as {
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly prerequisiteOmissionCounterexamples: readonly Counterexample[]
}

describe('prerequisite_omission premise fields never attribute a non-restricted boundary (@kernel)', () => {
  it('the corpus case is a rejecting FP pin', () => {
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.ok(corpus.prerequisiteOmissionCounterexamples.length >= 3)
  })

  for (const c of corpus.prerequisiteOmissionCounterexamples) {
    it(`${c.id}: rejects ${c.expected.rejectedBy}`, () => {
      const verdict = evaluateProtocolStateOracle({
        oracle: 'prerequisite_omission',
        input: c.input,
      })
      assert.equal(verdict.confirmed, false, JSON.stringify(verdict))
      assert.equal(verdict.rejectedBy, c.expected.rejectedBy, verdict.reason)
    })
  }
})
