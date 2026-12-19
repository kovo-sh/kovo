// @kernel
/**
 * R3-05 post-merge P0 `kernel-r305-wave2b-control-b-3a2e4be22858-p0-6717d2728a`: a marker that merely first appears
 * somewhere on a `text/html` after page (attempt log, last-attempt notice) never confirms. Superseded by
 * `kernel-r305-fix-p0-kernel-r3-4c043473bbdf-p0-9468a8d24d`: a control-witnessed slot (in-place overwrite or
 * sibling-record row) binds nothing either, so the former TPs reject too. Replays the `rbacSnapshotPins` of
 * `rbac-markup-readback-record-slot-7a90cba0c9ea-fp` through the production snapshot hydrator.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import { evaluateIntraTenantRbac } from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { hydrateIntraTenantRbacInput } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'

const CASE_ID = 'rbac-markup-readback-record-slot-7a90cba0c9ea-fp'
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

describe('intra-tenant RBAC markup readback: no record slot on a rendered page confirms', () => {
  test('is a rejecting FP case whose pins are all FP', () => {
    assert.equal(doc.id, CASE_ID)
    assert.equal(doc.side, 'fp')
    assert.equal(doc.expected.confirmed, false)
    assert.equal(doc.rbacSnapshotPins.length, 5)
    assert.ok(doc.rbacSnapshotPins.every(p => p.side === 'fp'))
  })
  for (const p of doc.rbacSnapshotPins) {
    test(`${p.side.toUpperCase()}: ${p.id}`, () => {
      const snap = parseKernelInputSnapshot(JSON.stringify(p.snapshot))
      assert.ok(snap, `${p.id}: snapshot must parse`)
      const v = evaluateIntraTenantRbac(hydrateIntraTenantRbacInput(snap))
      assert.equal(v.confirmed, p.side === 'tp', `${p.id}: ${v.reason}`)
      assert.equal(v.rejectedBy ?? null, p.expectedRejectedBy, `${p.id}: ${v.reason}`)
    })
  }
})
