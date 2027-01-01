/**
 * Independent R3-05 kernel review pins for the source-read checks of `exported-artifact-read-effect.ts`: the owner's
 * reads before and after the export are each judged, so one good read never stands in for the other.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import { settleCausalProofRequest } from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import type { ExportedArtifactCausalRequest } from '../src/server/kernel/causal/adapters/exported-artifact-causal-adapter.ts'

interface ArtifactPin {
  readonly id: string
  readonly expected: { readonly confirmed: boolean; readonly reason: string }
  readonly request: ExportedArtifactCausalRequest
}
const CASE_ID = 'r305-cc1132-c2-source-read-one-arm-review-fp'
const PINS = (
  JSON.parse(readFileSync(new URL(`./parity/corpus/${CASE_ID}.json`, import.meta.url), 'utf8')) as {
    readonly exportedArtifactPins: readonly ArtifactPin[]
  }
).exportedArtifactPins

const reasonOf = (request: ExportedArtifactCausalRequest): string => {
  const r = settleCausalProofRequest(request)
  if (r.ok) return 'confirmed'
  return 'cause' in r.unsat ? r.unsat.code : String(r.unsat.reason)
}
/** The round with the source reads' answers swapped, so the earlier read is the one that fails. */
const swapped = (request: ExportedArtifactCausalRequest): ExportedArtifactCausalRequest => {
  const row = (id: string) => request.ledger.find(x => x.exchangeId === id)!
  const answer = (id: string) => ({ status: row(id).status, responseBody: row(id).responseBody })
  const ledger = request.ledger.map(x => {
    if (x.exchangeId === 'before') return { ...x, ...answer('after') }
    return x.exchangeId === 'after' ? { ...x, ...answer('before') } : x
  })
  return { ...request, ledger }
}

describe(`${CASE_ID} corpus pins (@kernel)`, () => {
  it('carries both one-arm failures', () => assert.equal(PINS.length, 2))
  for (const pin of PINS)
    it(`${pin.id} rejects whichever read fails`, () => {
      assert.equal(pin.expected.confirmed, false)
      assert.equal(reasonOf(pin.request), pin.expected.reason)
      assert.equal(reasonOf(swapped(pin.request)), pin.expected.reason)
    })
})
