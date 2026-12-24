/**
 * R3-05 P0 339ccbd00dc3: SQL Token-Containment Law rule 4 reads the WHOLE decoded request plane. A literal the client
 * opened anywhere outside the slot's leaf value (a path segment, raw, percent-encoded or twice-encoded, a query or
 * form key, a header name) is a console / DSL transcript, never a breakout: `operand_not_host_fresh`. The confirming
 * noisy-TP pin keeps percent escapes of non-quote bytes in the path and keys, so rule 4 never over-reads them.
 * Pins: `tests/parity/corpus/r305-sql-containment-request-plane-opener-339ccbd00dc3-fp.json` `sqlContainmentPins`.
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
  'parity/corpus/r305-sql-containment-request-plane-opener-339ccbd00dc3-fp.json',
)
const PINS = (JSON.parse(readFileSync(FILE, 'utf8')) as { sqlContainmentPins: SqlPin[] })
  .sqlContainmentPins
type Mutable<T> = { -readonly [K in keyof T]: Mutable<T[K]> }
const roundOf = (id: string): Mutable<SqlContainmentRound> => {
  const p = PINS.find(x => x.id === id)
  assert.ok(p, `missing pin ${id}`)
  return structuredClone(p.round) as Mutable<SqlContainmentRound>
}
const TP = 'sql-containment-percent-noisy-path-and-keys-339ccbd00dc3-tp'

describe('SQL containment rule 4: the client opener off the slot leaf value never confirms', () => {
  test('the pin set carries a confirming TP beside every rejecting plane', () => {
    assert.ok(PINS.some(p => p.side === 'tp' && p.expected.confirmed))
    assert.ok(PINS.filter(p => p.side === 'fp').length >= 6)
    for (const p of PINS) assert.equal(p.expected.confirmed, p.side === 'tp', p.id)
  })
  for (const pin of PINS)
    test(`${pin.id} => ${pin.expected.reasonCode}`, () => {
      const v = settleQueryDifferentialRound(structuredClone(pin.round))
      assert.equal(v.confirmed, pin.expected.confirmed, v.reason)
      assert.equal(v.reasonCode, pin.expected.reasonCode, v.reason)
    })
  test('a quote in the method or the recorded origin is a client byte too', () => {
    const viaMethod = roundOf(TP)
    viaMethod.probe.method = "GET'"
    assert.equal(
      settleQueryDifferentialRound(viaMethod as SqlContainmentRound).reasonCode,
      'operand_not_host_fresh',
    )
    const viaOrigin = roundOf(TP)
    viaOrigin.probe.origin = "http://app-a.test/'"
    assert.equal(
      settleQueryDifferentialRound(viaOrigin as SqlContainmentRound).reasonCode,
      'operand_not_host_fresh',
    )
  })
  test('a lone percent or a non-quote escape in another leaf stays a TP', () => {
    const r = roundOf(TP)
    r.probe.pathAndQuery = `${r.probe.pathAndQuery}&note=100%25%2520off`
    assert.equal(settleQueryDifferentialRound(r as SqlContainmentRound).confirmed, true)
  })
})
