/**
 * Independent R3-05 review pin for recall-1a9df84320 (`asStrippedReplay`): an anonymous replay that lacks the persona's
 * anti-forgery body field binds only when it is refused 401. A 403 may be the anti-forgery check's own refusal, and a
 * generic token field may select the object, so both keep rejecting; the 401 twins confirm.
 *
 * Pins: `tests/parity/corpus/r305-recall-1a9df84320-850389ccb72a-fp.json` `c21Pins`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'

import {
  evaluateStepUpFactorBypass,
  type StepUpFactorBypassInput,
} from '../src/server/kernel/oracles/protocol-state.ts'

interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly expectedRejectedBy?: string
  readonly input: StepUpFactorBypassInput
}
const CASE_ID = 'r305-recall-1a9df84320-850389ccb72a-fp'
const corpus = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${CASE_ID}.json`, import.meta.url), 'utf8'),
) as { readonly id: string; readonly side: string; readonly c21Pins: readonly Pin[] }

describe('a token-less anonymous step-up replay binds only beside a 401 (@kernel)', () => {
  test('the corpus case carries FP variants and confirming twins', () => {
    assert.equal(corpus.id, CASE_ID)
    assert.equal(corpus.side, 'fp')
    for (const side of ['fp', 'tp']) assert.ok(corpus.c21Pins.some(p => p.side === side))
  })
  for (const p of corpus.c21Pins)
    test(`corpus ${p.id}: ${p.side === 'fp' ? `rejects ${p.expectedRejectedBy}` : 'confirms'}`, () => {
      const v = evaluateStepUpFactorBypass(structuredClone(p.input))
      assert.equal(v.confirmed, p.side === 'tp', `${p.id}: ${v.reason}`)
      if (p.side === 'fp') assert.equal(v.rejectedBy, p.expectedRejectedBy, v.reason)
    })
})
