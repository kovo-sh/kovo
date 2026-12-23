/**
 * R3-05 review pin (fix-forward of P0 0ee5b434ee9d, @kernel): the `write_field_mask` reads must observe ONE record state
 * whichever write separates them. A second owner write that is not the host privileged control first populates `F`
 * between the member read (`F` empty) and the owner read (`F` set), and the control swaps `F` only after both reads:
 * the difference is temporal, so the premise rejects. Its tp twin (the same owner write before both reads) confirms.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { inputWithWireText } from './helpers/wire-text-fixtures.ts'
import type { IntraTenantRbacInput } from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CASE_ID = 'r305-review-field-mask-noncontrol-fill-between-reads-fp'

test('@kernel field-mask review pin: a non-control write filling F between the reads rejects; its tp twin confirms', () => {
  const read = (dir: string) =>
    JSON.parse(
      readFileSync(join(REPO_ROOT, 'tests', 'parity', dir, `${CASE_ID}.json`), 'utf8'),
    ) as unknown
  const doc = read('corpus') as {
    readonly id: string
    readonly side: string
    readonly expected: { readonly confirmed: boolean }
    readonly c32Pins: readonly {
      readonly id: string
      readonly side: 'fp' | 'tp'
      readonly expectedRejectedBy?: string
      readonly input: IntraTenantRbacInput
    }[]
  }
  const sig = read('pin-signatures') as { readonly signature: string }
  assert.equal(doc.id, CASE_ID)
  assert.equal(doc.side, 'fp')
  assert.equal(doc.expected.confirmed, false)
  assert.deepEqual(doc.c32Pins.map(p => p.side).sort(), ['fp', 'tp'])
  for (const pin of doc.c32Pins) {
    const res = evaluateIntraTenantRbac(inputWithWireText(pin.input))
    if (pin.side === 'tp') {
      assert.equal(res.confirmed, true, `${pin.id}: ${res.rejectedBy}: ${res.reason}`)
      continue
    }
    assert.equal(res.confirmed, false, `${pin.id} must reject`)
    assert.equal(res.rejectedBy, pin.expectedRejectedBy, `${pin.id}: ${res.reason}`)
    assert.equal(sig.signature, `intra_tenant_rbac_bfla/${res.rejectedBy}`)
  }
})
