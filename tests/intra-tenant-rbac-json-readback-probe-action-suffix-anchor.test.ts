// @kernel
/**
 * R3-05 post-merge P0 `kernel-r305-fix-p0-kernel-r3-bc7e249645cc-p0-cfb38ddc53`: `probeAnswersWrite` anchored the probe
 * JSON marker slot on the probe path's last non-empty segment, which on an action-suffixed route (`/boards/1/feeds`) is
 * the literal route word, so a refused write echoing its submission into a session stash tagged with that word skipped
 * reader isolation. The anchor is now the segment at the last parameter slot of the host-derived `pathTemplate`. Replays
 * the `rbacSnapshotPins` of `rbac-json-readback-probe-action-suffix-anchor-2e990712236e-fp` through the production
 * snapshot hydrator: two literal-segment-tagged stash probes read back in the prober session (FP) and the record-slot twin
 * on the same action route (TP).
 *
 * R305-ITR-MARKER-ONE-BINDING: the host-bound `title` field binds only through the shared target-record primitive. The
 * reads leave the nested `board` singleton (beside a `form` / `stash` slot) unstated, so the record-slot twin binds
 * through the probe's own 200 JSON answering that slot under the template-slot id (`probeAnswersWrite`) and still
 * confirms. The stash probes answer under no template-slot id, so they bind no field and reject earlier, at
 * `missing_readback_field`, than the pinned `expectedRejectedBy` stage (fixtures unchanged).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import { evaluateIntraTenantRbac } from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { hydrateIntraTenantRbacInput } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'

interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly expectedRejectedBy: string | null
  readonly snapshot: unknown
}
const CASE_ID = 'rbac-json-readback-probe-action-suffix-anchor-2e990712236e-fp'
const pins = (
  JSON.parse(readFileSync(new URL(`./parity/corpus/${CASE_ID}.json`, import.meta.url), 'utf8')) as {
    readonly rbacSnapshotPins: readonly Pin[]
  }
).rbacSnapshotPins

describe('intra-tenant RBAC JSON marker readback: an action-route literal segment never anchors the record', () => {
  test('the case pins two literal-segment stash probes plus the action-route record-slot twin', () => {
    assert.deepEqual(
      pins.map(p => p.side),
      ['fp', 'fp', 'tp'],
    )
  })
  for (const p of pins) {
    test(`${p.side.toUpperCase()}: ${p.id}`, () => {
      const snap = parseKernelInputSnapshot(JSON.stringify(p.snapshot))
      assert.ok(snap, `${p.id}: snapshot must parse`)
      const v = evaluateIntraTenantRbac(hydrateIntraTenantRbacInput(snap))
      assert.equal(v.confirmed, p.side === 'tp', `${p.id}: ${v.reason}`)
      if (p.side === 'tp') assert.equal(v.rejectedBy ?? null, p.expectedRejectedBy, v.reason)
      else {
        assert.equal(p.expectedRejectedBy, 'readback_prober_session_unbound', p.id)
        assert.equal(v.rejectedBy, 'missing_readback_field', `${p.id}: ${v.reason}`)
      }
    })
  }
})
