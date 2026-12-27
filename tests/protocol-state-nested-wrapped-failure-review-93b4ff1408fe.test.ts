// @kernel @fixes pmr-93b4ff1408fe
/**
 * R3-05 review of pmr-93b4ff1408fe: a global expiry the bystander's read reports inside a nested wrapper
 * (`{"data":{"results":[{"code":401,"error":..}]}}`, `{"data":{"code":401,"error":..}}`) never confirms as an
 * actor-caused logout; a live nested list whose failed row shares every member of a healthy row still confirms.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import {
  evaluateForcedSessionInvalidation,
  type ForcedSessionInvalidationInput,
} from '../src/server/kernel/oracles/protocol-state-reauth.ts'
import { readEnvelope } from '../src/server/kernel/support/protocol-state-arms-view.ts'

const CASE_ID = 'r305-fsi-nested-wrapped-failure-review-93b4ff1408fe-fp'
const { publicDataPins: pins } = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${CASE_ID}.json`, import.meta.url), 'utf8'),
) as {
  readonly publicDataPins: readonly {
    readonly id: string
    readonly side: 'tp' | 'fp'
    readonly expectedRejectedBy: string | null
    readonly input: ForcedSessionInvalidationInput
  }[]
}

test('the case pins both sides of the boundary', () => {
  assert.deepEqual([...new Set(pins.map(p => p.side))].sort(), ['fp', 'tp'])
})
test('TP twin: a live nested list whose failed row shares every member of a healthy row confirms', () => {
  const tps = pins.filter(p => p.side === 'tp')
  assert.equal(tps.length, 1)
  for (const p of tps)
    assert.equal(evaluateForcedSessionInvalidation(structuredClone(p.input)).confirmed, true, p.id)
})
for (const p of pins)
  test(`forced_session_invalidation (${p.side}): ${p.id}`, () => {
    const v = evaluateForcedSessionInvalidation(structuredClone(p.input))
    assert.equal(v.confirmed, p.side === 'tp', v.reason)
    assert.equal(v.rejectedBy ?? null, p.expectedRejectedBy, v.reason)
  })
test('a deeply nested wrapper reads without exhausting the stack', () => {
  let body: unknown = { code: 401, error: 'unauthenticated' }
  for (let i = 0; i < 50_000; i++) body = { data: body }
  assert.equal(readEnvelope(body, 'single_read'), 'ambiguous')
})
