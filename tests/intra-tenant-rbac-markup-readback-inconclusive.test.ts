// @kernel
/**
 * Post-merge P0 `pmr-59b3c9f2a1b5` (second fix-forward after `kernel-r305-fix-p0-kernel-r3-4c043473bbdf-p0-9468a8d24d`).
 * The shared contract is the closed marker readback outcome (`support/rbac-markup-readback.ts`):
 *  - predecessor failure path: a refused write rendered on a server-rendered page (clean twin) never confirms, and
 *  - this finding's failure path: that same markup readback is ambiguity, never a refutation. It rejects
 *    `markup_readback_unbound` (inconclusive), so a real committed SSR / export-file write never poisons its lead the
 *    way the refuted `readback_marker_not_observed` / `readback_persona_mismatch` did. A decoded JSON readback without
 *    the marker stays a refutation.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import type { FactExchange } from '../src/server/kernel/fact-graph/types.ts'
import { evaluateIntraTenantRbac } from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { markerReadbackOutcome } from '../src/server/kernel/support/rbac-markup-readback.ts'
import {
  classifyKernelRejectCode,
  isKernelRefutation,
} from '../src/server/verify/leads/reject-lattice.ts'
import { hydrateIntraTenantRbacInput } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'

interface Pin {
  readonly id: string
  readonly snapshot: unknown
}
const pins = (id: string): readonly Pin[] =>
  (
    JSON.parse(readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8')) as {
      readonly rbacSnapshotPins: readonly Pin[]
    }
  ).rbacSnapshotPins

const MARKUP_CASES = [
  // predecessor: refused-write clean twins (in-place notice, sibling activity row, sole verbatim attempt log)
  'rbac-markup-readback-refused-write-clean-twin-0e3b729a84de-fp',
  // readbacks in the prober's own session (formerly the refuted `readback_persona_mismatch`)
  'rbac-markup-prober-session-echo-0dfe9676ac8e-fp',
  'rbac-markup-readback-record-slot-7a90cba0c9ea-fp',
]

const fact = (responseJson: unknown): FactExchange => ({ responseJson }) as unknown as FactExchange
const MARKER = 'kovo_rb_0123456789abcdef'

describe('pmr-59b3c9f2a1b5: a markup readback is inconclusive, never refuted', () => {
  for (const id of MARKUP_CASES) {
    for (const p of pins(id)) {
      test(`${id} / ${p.id}: rejects without confirming or refuting`, () => {
        const snap = parseKernelInputSnapshot(JSON.stringify(p.snapshot))
        assert.ok(snap, `${p.id}: snapshot must parse`)
        const v = evaluateIntraTenantRbac(hydrateIntraTenantRbacInput(snap))
        assert.equal(v.confirmed, false, v.reason)
        assert.equal(v.rejectedBy, 'markup_readback_unbound', v.reason)
        assert.equal(classifyKernelRejectCode(v.rejectedBy!), 'inconclusive')
        assert.equal(isKernelRefutation(v.rejectedBy!), false)
      })
    }
  }

  test('the closed outcome keeps JSON counter-evidence a refutation and markup unbound', () => {
    assert.equal(
      markerReadbackOutcome(fact(undefined), fact(undefined), 'title', MARKER),
      'markup_unbound',
    )
    assert.equal(
      markerReadbackOutcome(fact({ title: 'old' }), fact({ title: 'old' }), 'title', MARKER),
      'json_marker_absent',
    )
    assert.equal(
      markerReadbackOutcome(fact({ title: 'old' }), fact({ title: MARKER }), 'title', MARKER),
      'observed',
    )
    assert.equal(
      markerReadbackOutcome(fact({ title: MARKER }), fact({ title: MARKER }), 'title', MARKER),
      'json_marker_absent',
    )
    assert.equal(isKernelRefutation('readback_marker_not_observed'), true)
    assert.equal(isKernelRefutation('markup_readback_unbound'), false)
  })
})
