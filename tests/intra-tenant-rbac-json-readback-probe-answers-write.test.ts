// @kernel
/**
 * R3-05 post-merge P0 `kernel-r305-fix-p0-kernel-r3-9f93a405d119-p0-3480115ccc`: the prober-session JSON readback rule
 * (`readback_prober_session_unbound`) exempted every host-ok `2xx` probe, yet a `200` server-rendered page, an empty
 * `204` or a `200` JSON body without the marker answers refused and committed writes alike (like the `303` of
 * `rbac-json-readback-prober-session-echo-01d4c504b54b-fp`). The probe answers the write only when its own decoded JSON
 * carries the marker in the cited readback field. Replays the `rbacSnapshotPins` of
 * `rbac-json-readback-prober-session-render-ok-ac73b85296ff-fp` through the production snapshot hydrator: three
 * render-ok probes read back in the prober session (FP) and a JSON probe answering the write (TP, still confirms).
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
const CASE_ID = 'rbac-json-readback-prober-session-render-ok-ac73b85296ff-fp'
const pins = (
  JSON.parse(readFileSync(new URL(`./parity/corpus/${CASE_ID}.json`, import.meta.url), 'utf8')) as {
    readonly rbacSnapshotPins: readonly Pin[]
  }
).rbacSnapshotPins

describe('intra-tenant RBAC JSON marker readback: only a probe whose JSON answers the write skips reader isolation', () => {
  test('the case pins the 200-render, 204 and marker-free JSON probes plus the answering clean twin', () => {
    assert.deepEqual(
      pins.map(p => p.side),
      ['fp', 'fp', 'fp', 'tp'],
    )
  })
  // R305-ITR-MARKER-ONE-BINDING: the reads name the probe target only through the nested `board` singleton, which never
  // states its own identity, and the `form` slot names none. The clean twin's probe answers its 200 JSON in that record
  // under the template-slot id (`probeAnswersWrite`, the shared binding's probe-answer witness), so it binds and
  // confirms; no render-ok FP probe answers that way, so each binds no field and rejects at `missing_readback_field`.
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
