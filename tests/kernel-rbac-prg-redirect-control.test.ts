// @kernel
/**
 * WAVE2B intra-tenant RBAC: a Post/Redirect/Get probe credited only against a privileged control that succeeds on its
 * own wire (host-ok `2xx`); a `text/html` marker readback never confirms (R3-05
 * `kernel-r305-fix-p0-kernel-r3-4c043473bbdf-p0-9468a8d24d`: a rendered page binds no marker to the probed record). Replays the `rbacSnapshotPins` of each corpus case through the production
 * snapshot hydrator. `6dd26071bc31` pins the redirect-back bypass: a `3xx` control status- and Location-identical to
 * the probe is no independent witness, so an echoed marker on the readback must not confirm.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import { evaluateIntraTenantRbac } from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { hydrateIntraTenantRbacInput } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'

interface PinCase {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly rbacSnapshotPins: readonly {
    readonly id: string
    readonly side: 'fp' | 'tp'
    readonly expectedRejectedBy: string | null
    readonly snapshot: unknown
  }[]
}
const load = (id: string): PinCase =>
  JSON.parse(
    readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8'),
  ) as PinCase

const CASES: readonly string[] = [
  'wave2b-rbac-prg-redirect-control-html-readback-fp',
  'wave2b-rbac-prg-redirect-back-control-6dd26071bc31-fp',
]

for (const id of CASES) {
  const doc = load(id)
  describe(`${id}: PRG probe, independent privileged control, DOM-leaf marker readback`, () => {
    test('is a rejecting FP case with >= 1 FP pin', () => {
      assert.equal(doc.id, id)
      assert.equal(doc.side, 'fp')
      assert.equal(doc.expected.confirmed, false)
      assert.ok(doc.rbacSnapshotPins.some(p => p.side === 'fp'))
    })
    for (const p of doc.rbacSnapshotPins) {
      test(`${p.side.toUpperCase()}: ${p.id}`, () => {
        const snap = parseKernelInputSnapshot(JSON.stringify(p.snapshot))
        assert.ok(snap, `${p.id}: snapshot must parse`)
        const v = evaluateIntraTenantRbac(hydrateIntraTenantRbacInput(snap))
        assert.equal(v.confirmed, p.side === 'tp', `${p.id}: ${v.reason}`)
        assert.equal(v.rejectedBy ?? null, p.expectedRejectedBy, `${p.id}: ${v.reason}`)
        // Replay determinism: a second evaluation of the same sealed facts yields the same verdict.
        const again = evaluateIntraTenantRbac(hydrateIntraTenantRbacInput(snap))
        assert.equal(again.rejectedBy, v.rejectedBy)
      })
    }
  })
}
