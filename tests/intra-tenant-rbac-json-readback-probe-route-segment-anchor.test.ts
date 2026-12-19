// @kernel
/**
 * R3-05 post-merge P0 `kernel-r305-fix-p0-kernel-r3-a9e9871d9b7b-p0-e4544052f7`: `probeAnswersWrite` anchored the probe
 * JSON marker slot to any object holding a scalar equal to ANY segment of the probe path, so a refused write echoing its
 * submission into a session stash tagged with a route / collection segment (the sole container naming that segment)
 * skipped reader isolation. The anchor is now the probe target id (the probe path's last non-empty segment). Replays the
 * `rbacSnapshotPins` of `rbac-json-readback-probe-route-segment-anchor-1c4558bfb405-fp` through the production snapshot
 * hydrator: two route-segment-tagged stash probes read back in the prober session (FP) and the record-slot twin (TP).
 *
 * R305-ITR-MARKER-ONE-BINDING: the reads name the probe target only through the nested `board` singleton, which never
 * states its own identity, so the record-slot twin binds through the probe's own 200 JSON answering that slot under the
 * template-slot id (`probeAnswersWrite`) and confirms. The `stash` / `form` probes answer under no template-slot id, bind
 * no field and reject earlier, at `missing_readback_field` (fixtures unchanged).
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
const CASE_ID = 'rbac-json-readback-probe-route-segment-anchor-1c4558bfb405-fp'
const pins = (
  JSON.parse(readFileSync(new URL(`./parity/corpus/${CASE_ID}.json`, import.meta.url), 'utf8')) as {
    readonly rbacSnapshotPins: readonly Pin[]
  }
).rbacSnapshotPins

describe('intra-tenant RBAC JSON marker readback: a stash tagged with a probe route segment never anchors the record', () => {
  test('the case pins two route-segment stash probes plus the record-slot clean twin', () => {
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
      else assert.equal(v.rejectedBy, 'missing_readback_field', `${p.id}: ${v.reason}`)
    })
  }
})
