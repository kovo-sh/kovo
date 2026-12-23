// @kernel
/**
 * R3-05 review of C60-1FILE-PRIOR-GRANT-SCOPE: production exchange views (H0b) keep every wire occurrence of a repeated
 * query key in the kernel `path` beside a last-value `query` record, and the oracle fact graph's merged target collapses
 * them. `tenancy-prior-grant-scope.ts` must still read the overridden wire pair (repeated key: public intent, no
 * addressed-elsewhere exemption, veto) while a single agreeing key keeps the clean exemption. Defensive control-vs-
 * variant QA, Rung-1 < 1s; runs the scopePins of `r305-c60-pgs-review-h0b-collapsed-query-key-fp`.
 *
 * R3-05 `c60-bb7de2f812` (`r305-proto-key-prior-grant-proto-header-fp`): the scope's request-header copy has a null
 * prototype, so a redemption header literally named `__proto__` is read (veto) instead of vanishing into the inherited
 * `Object.prototype` setter (the grant was dismissed as addressed elsewhere).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { priorRunGrantVeto } from '../src/server/kernel/oracles/tenancy-prior-grant-scope.ts'

const PIN = 'r305-c60-pgs-review-h0b-collapsed-query-key-fp'
type ScopeInput = Parameters<typeof priorRunGrantVeto>[0]
type ScopePin = {
  id: string
  side: 'fp' | 'tp'
  entry: 'prior_run_grant'
  owner: string
  input: ScopeInput
  expected: { vetoed: boolean }
}

const PINS = [
  [PIN, 'H0b-collapsed repeated query keys stay two readings'],
  [
    'r305-proto-key-prior-grant-proto-header-fp',
    'a __proto__ redemption header is read, never dropped',
  ],
] as const

for (const [pin, title] of PINS)
  describe(`${pin}: ${title}`, () => {
    const file = join(import.meta.dirname, 'parity/corpus', `${pin}.json`)
    const doc = JSON.parse(readFileSync(file, 'utf8')) as {
      id: string
      side: string
      expected: { confirmed: boolean }
      scopePins: ScopePin[]
    }
    it('is a rejecting FP case with FP pins and clean TP twins', () => {
      assert.equal(doc.id, pin)
      assert.equal(doc.side, 'fp')
      assert.equal(doc.expected.confirmed, false)
      assert.ok(
        doc.scopePins.some(p => p.side === 'fp') && doc.scopePins.some(p => p.side === 'tp'),
      )
      for (const p of doc.scopePins) assert.equal(p.expected.vetoed, p.side === 'fp', p.id)
    })
    for (const p of doc.scopePins) {
      it(`${p.side.toUpperCase()}: ${p.id}`, () => {
        const v = priorRunGrantVeto(p.input, { confirmed: true, evidence: {} }, p.owner)
        assert.equal(!v.confirmed, p.expected.vetoed)
      })
    }
  })
