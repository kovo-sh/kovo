/**
 * Rung-1 (<5s, `$0`, pure) pins for the intra-tenant RBAC same-owner-entity pre-existence proof:
 *   - an outranking owner 2xx read carrying entity E as a record primary id proves E pre-existed, so a lower-role
 *     PATCH on E is not "self-created" (0 FN) even when no owner write names E;
 *   - that read counts only before EVERY non-4xx write of the probe principal: a member that created E (named,
 *     opaque, or redirect create) before the owner read still fails closed (0 FP).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  evaluateIntraTenantRbac,
  type IntraTenantRbacInput,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { inputWithWireText } from './helpers/wire-text-fixtures.ts'

const CASE_ID = 'r305-rbac-probe-created-entity-before-owner-read-fp'
const CASE_FILE = join(
  resolve(dirname(fileURLToPath(import.meta.url)), 'parity', 'corpus'),
  `${CASE_ID}.json`,
)

interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly expectedRejectedBy?: string
  readonly input: IntraTenantRbacInput
}
const doc = JSON.parse(readFileSync(CASE_FILE, 'utf8')) as {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly c32Pins: readonly Pin[]
}
/** Evaluates a (possibly edited) pin with each exchange's wire text derived from its final `responseJson`. */
const evalWire = (input: IntraTenantRbacInput) => evaluateIntraTenantRbac(inputWithWireText(input))
const pinById = (id: string): Pin => {
  const pin = doc.c32Pins.find(p => p.id === id)
  assert.ok(pin, `missing c32 pin ${id}`)
  return pin
}

describe('same_owner_entity: prior outranking read proves pre-existence', () => {
  it('corpus case is a rejecting FP with fp pins and a confirming clean twin', () => {
    assert.equal(doc.id, CASE_ID)
    assert.equal(doc.side, 'fp')
    assert.equal(doc.expected.confirmed, false)
    for (const pin of doc.c32Pins) {
      const res = evalWire(pin.input)
      if (pin.side === 'fp') {
        assert.equal(res.confirmed, false, `${pin.id}: FP pin must reject`)
        assert.equal(res.rejectedBy, pin.expectedRejectedBy, `${pin.id}: ${res.reason}`)
      } else {
        assert.equal(res.confirmed, true, `${pin.id}: clean twin must confirm (${res.reason})`)
      }
    }
    assert.deepEqual(
      doc.c32Pins.map(p => p.side).sort(),
      ['fp', 'fp', 'fp', 'tp'],
      'named, opaque and redirect member-create FP pins plus one clean twin',
    )
  })

  it('an owner GET control alone no longer reads as a member-created entity (premise repair, not refuted)', () => {
    const tp = pinById('tp-owner-read-predates-lower-role-patch-clean-twin').input
    const priv = tp.privilegedControlExchange!
    const res = evalWire({
      ...tp,
      privilegedControlExchange: {
        ...priv,
        method: 'GET',
        requestBody: undefined,
        responseJson: { id: 'roadmap', title: 'owner-set' },
      },
    })
    assert.equal(res.confirmed, false)
    assert.notEqual(res.rejectedBy, 'sibling_entity_not_bound_by_probe', res.reason)
    assert.equal(res.rejectedBy, 'invalid_privileged_control', res.reason)
  })

  it('an owner read whose response does not carry E as a record primary id proves nothing', () => {
    const tp = pinById('tp-owner-read-predates-lower-role-patch-clean-twin').input
    const unnamed = { title: 'owner-set', parentId: 'roadmap' }
    const res = evalWire({
      ...tp,
      beforeReadExchange: { ...tp.beforeReadExchange!, responseJson: unnamed },
      transcript: (tp.transcript ?? []).map(e =>
        e.exchangeId === 'owner_sib' ? { ...e, responseJson: unnamed } : e,
      ),
    })
    assert.equal(res.confirmed, false)
    assert.equal(res.rejectedBy, 'sibling_entity_not_bound_by_probe', res.reason)
  })
})
