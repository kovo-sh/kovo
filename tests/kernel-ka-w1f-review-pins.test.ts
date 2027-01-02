/**
 * @kernel
 * Independent review pins for the SQL containment, `algebraic_eval` and `blind_exec` refusals: runs the
 * `sqlContainmentPins` and `blindExecPins` of `r305-ka-w1f-review-lower-tier-and-journal-{fp,tp}.json` and
 * `r305-ka-w1f-review2-later-statement-{fp,tp}.json` (their `causalEvalExecPins` run in `tests/kernel-parity-pin.test.ts`). In each confirming admin round the boundary crossed is the
 * viewer's own request being executed with operands no admin ever sent. All fixtures are synthetic (`app-a`).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import {
  settleQueryDifferentialRound,
  type SqlContainmentRound,
} from '../src/server/kernel/causal/adapters/observational-quotient-adapter.ts'
import { createKernel, type BlindExecCausalRequest } from '../src/server/kernel/index.ts'

interface Pins {
  readonly sqlContainmentPins: readonly {
    readonly id: string
    readonly expected: { readonly confirmed: boolean; readonly reasonCode: string }
    readonly round: SqlContainmentRound
  }[]
  readonly blindExecPins: readonly {
    readonly id: string
    readonly expected: { readonly confirmed: boolean; readonly reason: string | null }
    readonly request: BlindExecCausalRequest
  }[]
}
const kernel = createKernel()

const CASES = [
  ['r305-ka-w1f-review-lower-tier-and-journal', 'fp'],
  ['r305-ka-w1f-review-lower-tier-and-journal', 'tp'],
  ['r305-ka-w1f-review2-later-statement', 'fp'],
  ['r305-ka-w1f-review2-later-statement', 'tp'],
] as const
for (const [name, side] of CASES)
  describe(`${name}-${side}`, () => {
    const file = `parity/corpus/${name}-${side}.json`
    const pins = JSON.parse(readFileSync(join(import.meta.dirname, file), 'utf8')) as Pins
    for (const { id, expected, round } of pins.sqlContainmentPins)
      it(`sql_containment ${id} => ${expected.reasonCode}`, () => {
        assert.equal(expected.confirmed, side === 'tp')
        const v = settleQueryDifferentialRound(round)
        assert.deepEqual([v.confirmed, v.reasonCode], [expected.confirmed, expected.reasonCode])
      })
    for (const { id, expected, request } of pins.blindExecPins)
      it(`blind_exec ${id} => ${expected.reason ?? 'confirmed'}`, () => {
        assert.equal(expected.confirmed, side === 'tp')
        const v = kernel.evaluateCausalProof(request)
        const why = v.ok
          ? null
          : `${v.rejectCode}:${'cause' in v.unsat ? v.unsat.code : v.unsat.reason}`
        assert.deepEqual([v.ok, why], [expected.confirmed, expected.reason])
      })
  })
