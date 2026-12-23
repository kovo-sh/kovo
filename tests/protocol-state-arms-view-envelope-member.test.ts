/**
 * R3-05 P0 kernel-r305-qa-207-leak7-p0-dab4bdb5ac06-p0-ada830ccc2 (protocol-state family, veto polarity):
 * `failureServesPartialData` dropped any top-level member named `extensions` or `details` and read a wrapped
 * failure-flagged item whose result is scalar-only as dataless. `sealedControlAccepted` then read an earlier own-session
 * whole-`200` step-up batch as refused, the `step_up_bypass` `grace_window_open` opener veto skipped it, and the
 * factor-less probe confirmed. No member name is reserved metadata in every protocol, and a wrapped item carrying
 * anything beside its own failure may have succeeded, so all of them are partial data (fail closed).
 *
 * Pins: `tests/parity/corpus/r305-qa207-leak7-envelope-member-3e54c2373ae0-fp.json` `c21Pins` (FP variants plus the
 * wrapped all-error-batch clean twin, which still confirms), replayed through the oracle and the dispatch root. The
 * Family C `admitSerialTwinInMultiStatus` `metadata_member_batch` / `wrapped_item_errors` clean-twin mutators replay
 * the class over the serial-twin TPs.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'

import * as H from '../src/server/kernel/oracles/protocol-state-helpers.ts'
import {
  evaluateProtocolStateOracle,
  evaluateStepUpFactorBypass,
  type StepUpFactorBypassInput,
} from '../src/server/kernel/oracles/protocol-state.ts'
import { failureServesPartialData } from '../src/server/kernel/support/protocol-state-arms-view.ts'

interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly expectedRejectedBy?: string
  readonly input: StepUpFactorBypassInput
}
const CASE_ID = 'r305-qa207-leak7-envelope-member-3e54c2373ae0-fp'
const corpus = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${CASE_ID}.json`, import.meta.url), 'utf8'),
) as {
  readonly id: string
  readonly side: string
  readonly expected: { confirmed: boolean }
  readonly c21Pins: Pin[]
}

const ex = (status: number, responseJson: unknown): H.ProtocolExchange =>
  ({ exchangeId: 'x', status, responseJson }) as unknown as H.ProtocolExchange

describe('a whole-200 failure envelope with a data-bearing member is no whole refusal (@kernel)', () => {
  test('the corpus case is a rejecting FP pin with a confirming clean twin', () => {
    assert.equal(corpus.id, CASE_ID)
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.ok(
      corpus.c21Pins.some(p => p.side === 'fp') && corpus.c21Pins.some(p => p.side === 'tp'),
    )
  })

  for (const p of corpus.c21Pins) {
    const want = p.side === 'fp' ? `rejects ${p.expectedRejectedBy}` : 'confirms'
    test(`corpus ${p.id}: ${want} (oracle and dispatch root)`, () => {
      for (const v of [
        evaluateStepUpFactorBypass(structuredClone(p.input)),
        evaluateProtocolStateOracle({ oracle: 'step_up_bypass', input: structuredClone(p.input) }),
      ]) {
        assert.equal(v.confirmed, p.side === 'tp', `${p.id}: ${v.reason}`)
        if (p.side === 'fp') assert.equal(v.rejectedBy, p.expectedRejectedBy, v.reason)
      }
    })
  }

  test('reader: no member name is metadata, and a wrapped item beside its own failure serves data', () => {
    for (const body of [
      { errors: [{ message: 'denied' }], extensions: { traceId: 't-1' } },
      { error: 'bad_code', details: { field: 'code', reason: 'mismatch' } },
      { error: 'bad_code', details: [{ field: 'code' }] },
      { errors: [{ index: 0 }], data: null, extensions: { cost: 3 } },
      { errors: [{ index: 0 }], results: [{ result: 'ok', errors: [{ message: 'warn' }] }] },
      { errors: [{ index: 0 }], results: [{ result: null, error: 'warn' }] },
      { errors: [{ index: 0 }], results: { ok: false, message: 'refused' } },
    ])
      assert.equal(failureServesPartialData(body), true, JSON.stringify(body))
  })

  test('reader: a wrapped all-failure batch and an empty wrapped batch serve no partial data', () => {
    for (const body of [
      { errors: [{ index: 0 }], results: [{ error: { code: 'invalid' } }] },
      { errors: [{ index: 0 }], results: [{ error: 'a' }, { ok: false, error: 'b' }] },
      { errors: [{ index: 0 }], results: { ok: false } },
      { ok: false, results: [] },
      { error: 'x', code: 403, message: 'refused' },
    ])
      assert.equal(failureServesPartialData(body), false, JSON.stringify(body))
  })

  test('helpers: a data-bearing member beside the failure is neither a refusal nor a denial', () => {
    const x = ex(200, { errors: [{ index: 1 }], extensions: { results: [{ verified: true }] } })
    assert.equal(H.isSemanticRefusal(x), false)
    assert.equal(H.isExplicitDenial(x), false)
    const refused = ex(200, { errors: [{ index: 0 }], results: [{ error: 'bad_code' }] })
    assert.equal(H.isSemanticRefusal(refused), true)
    assert.equal(H.isExplicitDenial(refused), true)
  })
})
