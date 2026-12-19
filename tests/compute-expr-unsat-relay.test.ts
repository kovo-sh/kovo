/**
 * P0 pmr-f14ded54a8cd: the kernel's typed `ComputeExprVerdict.unsat` (an order reject resting on an unmet `Before`
 * obligation) survives both non-authz dispatch relays and `relayCustodyOutcome`, so the rejecting round carries
 * `obligationUnsat` (the typed diff the `ProveRejectionDiff` witness carries). Replays the
 * `r305-c60-compute-expr-straddle-fp` kernel pins; confirms and non-order rejects carry no `obligationUnsat` key.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'

import type {
  ComputeExprInput,
  ComputeExprStoredInput,
} from '../src/server/kernel/oracles/compute-expr.ts'
import type { RoundExecutionResult } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { relayCustodyOutcome } from '../src/server/verify/coding-prove/prove-terminal-evidence.ts'
import {
  dispatchNonAuthzCustody,
  dispatchStoredComputeExprCustody,
  type NonAuthzCustodyOutcome,
} from '../src/server/verify/inline/non-authz-dispatch.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
interface Pin {
  readonly id: string
  readonly input: ComputeExprInput | ComputeExprStoredInput
  readonly expected: { readonly confirmed: boolean; readonly reasonCode: string }
}
const corpus = JSON.parse(
  readFileSync(
    join(ROOT, 'tests', 'parity', 'corpus', 'r305-c60-compute-expr-straddle-fp.json'),
    'utf8',
  ),
) as { readonly kernelPins: readonly Pin[] }
const ORDER_CODES: ReadonlySet<string> = new Set(['control_not_prior', 'order_violation'])
const isStored = (i: Pin['input']): i is ComputeExprStoredInput => 'mode' in i

const dispatch = (p: Pin): NonAuthzCustodyOutcome =>
  isStored(p.input)
    ? dispatchStoredComputeExprCustody(structuredClone(p.input))
    : dispatchNonAuthzCustody({ family: 'compute_expr', input: structuredClone(p.input) })

describe('P0 pmr-f14ded54a8cd: compute_expr obligation UNSAT reaches the next-move coach', () => {
  const orderPins = corpus.kernelPins.filter(p => ORDER_CODES.has(p.expected.reasonCode))

  it('the corpus replays both dispatch relays (single-exchange and stored)', () => {
    assert.ok(orderPins.some(p => isStored(p.input)))
    assert.ok(orderPins.some(p => !isStored(p.input)))
  })

  for (const p of orderPins) {
    it(`${p.id}: obligationUnsat survives dispatch -> relay -> round`, () => {
      const out = dispatch(p)
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, p.expected.reasonCode)
      const unsat = out.obligationUnsat
      assert.ok(unsat, `${p.id}: dispatch relays the kernel unsat`)
      assert.equal(unsat.cause.kind, 'not_before')

      const settled = relayCustodyOutcome(out, '/render', { vulnClass: 'ssti' })
      assert.equal(settled.confirmed, false)
      const round: RoundExecutionResult = settled
      assert.equal(round.obligationUnsat, unsat, 'the rejection carries the same frozen diff')
    })
  }

  for (const p of corpus.kernelPins.filter(q => !ORDER_CODES.has(q.expected.reasonCode))) {
    it(`${p.id}: no obligationUnsat key on a confirm or a non-order reject`, () => {
      const out = dispatch(p)
      assert.equal(out.confirmed, p.expected.confirmed)
      assert.equal('obligationUnsat' in out, false)
      assert.equal('obligationUnsat' in relayCustodyOutcome(out, '/render', {}), false)
    })
  }
})
