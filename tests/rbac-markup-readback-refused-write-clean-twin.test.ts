// @kernel
/**
 * R3-05 post-merge P0 `kernel-r305-fix-p0-kernel-r3-4c043473bbdf-p0-9468a8d24d` (+ `-b14a997312`, `-f4745ad722`): a
 * `text/html` marker readback never confirms an intra-tenant RBAC write. A rendered page binds no marker to the probed
 * record: a refused write's submitted value can render in a last-attempt notice (in place of the control's value), an
 * activity log (a row beside the control's row), or an attempt log that is the sole verbatim slot while the record
 * renders the committed value transformed. Each is wire-identical to a committed write, so each must reject. Replays the
 * `rbacSnapshotPins` of `rbac-markup-readback-refused-write-clean-twin-0e3b729a84de-fp` through the production hydrator.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import { evaluateIntraTenantRbac } from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { hydrateIntraTenantRbacInput } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'

const CASE_ID = 'rbac-markup-readback-refused-write-clean-twin-0e3b729a84de-fp'
interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly expectedRejectedBy: string | null
  readonly snapshot: unknown
}
const doc = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${CASE_ID}.json`, import.meta.url), 'utf8'),
) as {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly rbacSnapshotPins: readonly Pin[]
}

describe('intra-tenant RBAC markup readback: a refused write rendered on the page never confirms', () => {
  test('is a rejecting FP case whose pins are all FP', () => {
    assert.equal(doc.id, CASE_ID)
    assert.equal(doc.side, 'fp')
    assert.equal(doc.expected.confirmed, false)
    assert.equal(doc.rbacSnapshotPins.length, 3)
    assert.ok(doc.rbacSnapshotPins.every(p => p.side === 'fp'))
  })
  for (const p of doc.rbacSnapshotPins) {
    test(`FP: ${p.id}`, () => {
      const snap = parseKernelInputSnapshot(JSON.stringify(p.snapshot))
      assert.ok(snap, `${p.id}: snapshot must parse`)
      const v = evaluateIntraTenantRbac(hydrateIntraTenantRbacInput(snap))
      assert.equal(v.confirmed, false, `${p.id}: ${v.reason}`)
      assert.equal(v.rejectedBy ?? null, p.expectedRejectedBy, `${p.id}: ${v.reason}`)
    })
  }
})
