/**
 * R3-05 P0 kernel-r305-dj-cw-s1b-kernel-fe4a4f8c03ac-p0-b98d8fec7f (@kernel): a `prerequisite_omission` effect leaf the
 * control terminal's request never carried proves only that SOME write ran. A server-maintained write-side flag every
 * write of the resource sets reproduces under a plain ungated edit, so a cross-actor gate or a conserved cost never
 * confirms: replays `tests/parity/corpus/r305-prereq-write-side-flag-e15d6a2cc2c1-fp.json` through the real
 * `protocol_state` dispatcher and pins each counterexample's fail-closed `effect_unattributed` rejection.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'

import {
  evaluateProtocolStateOracle,
  type ProtocolStateOracleRequest,
} from '../src/server/kernel/oracles/protocol-state.ts'
import { classifyKernelRejectCode } from '../src/server/verify/leads/reject-lattice.ts'

type Input = Extract<ProtocolStateOracleRequest, { oracle: 'prerequisite_omission' }>['input']
interface Counterexample {
  readonly id: string
  readonly boundary: string
  readonly input: Input
  readonly expected: { readonly confirmed: false; readonly rejectedBy: string }
}
const corpus = JSON.parse(
  readFileSync(
    new URL('./parity/corpus/r305-prereq-write-side-flag-e15d6a2cc2c1-fp.json', import.meta.url),
    'utf8',
  ),
) as {
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly prerequisiteOmissionCounterexamples: readonly Counterexample[]
}

describe('prerequisite_omission write-side flag is never the gated effect (@kernel)', () => {
  it('the corpus case is a rejecting FP pin covering both unattributed boundaries', () => {
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    const kinds = corpus.prerequisiteOmissionCounterexamples.map(c => c.input.boundary.kind)
    assert.deepEqual(kinds.sort(), ['cost_bypass', 'cross_actor_gate'])
  })

  for (const c of corpus.prerequisiteOmissionCounterexamples) {
    it(`${c.id}: a plain edit setting only the write-side flag rejects (${c.boundary})`, () => {
      const verdict = evaluateProtocolStateOracle({
        oracle: 'prerequisite_omission',
        input: c.input,
      })
      assert.equal(verdict.confirmed, false, JSON.stringify(verdict))
      assert.equal(verdict.rejectedBy, c.expected.rejectedBy, verdict.reason)
    })
  }

  it('effect_unattributed is a premise gap, never a refutation of the operation', () => {
    assert.equal(
      classifyKernelRejectCode('prerequisite_omission_effect_unattributed'),
      'premise_gap',
    )
  })
})
