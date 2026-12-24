/**
 * R3-05 review of P0 3396669cd1: SQL Token-Containment Law rule 4 reads a client opener at EVERY lenient
 * percent-decoding layer, however deep (a `%25` chain, or a composite chain whose escape digits are themselves
 * escaped), and in one linear decoding pass: a deep chain in a non-slot leaf, key or path segment rejects
 * `operand_not_host_fresh`; equally deep chains that decode to non-quote bytes stay a TP.
 * Pins: `tests/parity/corpus/r305-sql-containment-deep-percent-opener-e171bbd3707d-fp.json` `sqlContainmentPins`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test } from 'node:test'

import {
  settleQueryDifferentialRound,
  type SqlContainmentRound,
} from '../src/server/kernel/causal/adapters/observational-quotient-adapter.ts'

interface SqlPin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly expected: { readonly confirmed: boolean; readonly reasonCode: string }
  readonly round: SqlContainmentRound
}
const FILE = join(
  import.meta.dirname,
  'parity/corpus/r305-sql-containment-deep-percent-opener-e171bbd3707d-fp.json',
)
const PINS = (JSON.parse(readFileSync(FILE, 'utf8')) as { sqlContainmentPins: SqlPin[] })
  .sqlContainmentPins
const TP = 'sql-containment-deep-percent-non-quote-chains-e171bbd3707d-tp'

describe('SQL containment rule 4: a deeply percent-encoded client opener never confirms', () => {
  test('the pin set carries a confirming TP beside every rejecting chain', () => {
    assert.ok(PINS.some(p => p.id === TP && p.side === 'tp' && p.expected.confirmed))
    assert.ok(PINS.filter(p => p.side === 'fp').length >= 3)
    for (const p of PINS) assert.equal(p.expected.confirmed, p.side === 'tp', p.id)
  })
  for (const pin of PINS)
    test(`${pin.id} => ${pin.expected.reasonCode}`, () => {
      const v = settleQueryDifferentialRound(structuredClone(pin.round))
      assert.equal(v.confirmed, pin.expected.confirmed, v.reason)
      assert.equal(v.reasonCode, pin.expected.reasonCode, v.reason)
    })
  test('a quote one layer below a long %25 chain in another leaf rejects (one decoding pass, not one per layer)', () => {
    const tp = PINS.find(p => p.id === TP)
    assert.ok(tp)
    const round = structuredClone(tp.round) as { probe: { pathAndQuery: string } }
    round.probe.pathAndQuery += `&z=%25${'25'.repeat(200_000)}27`
    const v = settleQueryDifferentialRound(round as unknown as SqlContainmentRound)
    assert.equal(v.reasonCode, 'operand_not_host_fresh', v.reason)
  })
})
