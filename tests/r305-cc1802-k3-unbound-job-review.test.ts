/**
 * Independent R3-05 kernel review pins for `exported-artifact-read-effect.ts`: an export whose job poll is unbound has no
 * minting exchange, so the checks that read one are not judged. Skipping them never lets the round confirm.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import { settleCausalProofRequest } from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import type { ExportedArtifactCausalRequest } from '../src/server/kernel/causal/adapters/exported-artifact-causal-adapter.ts'
import { alsoFailedGatesOf } from '../src/server/kernel/causal/effects/exported-artifact-read-effect.ts'

interface ArtifactPin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly expected: {
    readonly confirmed: boolean
    readonly reason: string
    readonly alsoFailedGates: readonly string[]
  }
  readonly request: ExportedArtifactCausalRequest
}
const CASE_ID = 'r305-cc1802-k3-unbound-job-skips-no-gate-fp'
const PINS = (
  JSON.parse(readFileSync(new URL(`./parity/corpus/${CASE_ID}.json`, import.meta.url), 'utf8')) as {
    readonly exportedArtifactPins: readonly ArtifactPin[]
  }
).exportedArtifactPins

describe(`${CASE_ID} corpus pins (@kernel)`, () => {
  it('carries both sides', () =>
    assert.deepEqual(
      PINS.map(p => p.side),
      ['fp', 'fp', 'tp'],
    ))
  for (const pin of PINS)
    it(`${pin.side} pin ${pin.id}`, () => {
      const r = settleCausalProofRequest(pin.request)
      assert.equal(r.ok && r.confirmed, pin.expected.confirmed)
      if (r.ok) return
      const reason = 'cause' in r.unsat ? r.unsat.code : r.unsat.reason
      assert.equal(reason, pin.expected.reason)
      assert.deepEqual(alsoFailedGatesOf(r.unsat), pin.expected.alsoFailedGates)
    })
})
